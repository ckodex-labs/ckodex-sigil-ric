//! Peer certificate identity extraction and tenant/operation authorization for mTLS.
//!
//! When mTLS is active, every RPC extracts the verified leaf certificate from
//! `request.peer_certs()` and enforces [`PeerAuthzPolicy`] before signing or
//! verifying.

use der::asn1::{Ia5StringRef, ObjectIdentifier, PrintableStringRef, Utf8StringRef};
use der::{Decode as _, Encode as _, Tag, Tagged as _};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use sigil_core::signing::hex_digest;
use sigil_session::MAX_IDENTITY_LEN;
use std::collections::{BTreeMap, BTreeSet};
use tonic::Request;
use x509_cert::Certificate;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};

const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// RPC operation gated by [`PeerAuthzPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcOperation {
    Issue,
    Verify,
}

/// Verified identity attributes extracted from a peer X.509 certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub subject_cn: Option<String>,
    pub uri_sans: Vec<String>,
    /// Lowercase hex SHA-256 of the peer certificate's DER SubjectPublicKeyInfo.
    pub spki_sha256: String,
}

impl PeerIdentity {
    /// Parse a DER-encoded X.509 leaf certificate into a [`PeerIdentity`].
    ///
    /// # Errors
    /// Returns [`AuthzError::InvalidClientCert`] if DER parsing or SPKI
    /// encoding fails.
    pub fn from_der(cert_der: &[u8]) -> Result<Self, AuthzError> {
        let cert = Certificate::from_der(cert_der)
            .map_err(|e| AuthzError::InvalidClientCert(e.to_string()))?;
        let spki_der = cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .map_err(|e| AuthzError::InvalidClientCert(e.to_string()))?;
        let spki_sha256 = hex_digest(&Sha256::digest(&spki_der));
        let subject_cn = extract_subject_cn(&cert);
        let uri_sans = extract_uri_sans(&cert)?;
        Ok(Self {
            subject_cn,
            uri_sans,
            spki_sha256,
        })
    }

    /// Canonical `caller_identity` stamped onto issued receipts under mTLS.
    /// Prefers a valid URI SAN, then valid Subject CN, then `spki:<sha256>`.
    #[must_use]
    pub fn caller_identity(&self) -> String {
        if let Some(uri) = self.uri_sans.iter().find(|u| is_valid_caller_identity(u)) {
            return uri.clone();
        }
        if let Some(cn) = self
            .subject_cn
            .as_deref()
            .filter(|cn| is_valid_caller_identity(cn))
        {
            return cn.to_string();
        }
        format!("spki:{}", self.spki_sha256)
    }
}

/// Permissions granted to one authenticated peer identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerPermissions {
    pub can_issue: bool,
    pub can_verify: bool,
    pub tenants: BTreeSet<String>,
}

impl PeerPermissions {
    /// True if `op` is permitted for this peer.
    #[must_use]
    pub const fn allows_operation(&self, op: RpcOperation) -> bool {
        match op {
            RpcOperation::Issue => self.can_issue,
            RpcOperation::Verify => self.can_verify,
        }
    }

    /// True if `tenant_id` is explicitly listed or wildcard `"*"` is granted.
    #[must_use]
    pub fn allows_tenant(&self, tenant_id: &str) -> bool {
        self.tenants.contains("*") || self.tenants.contains(tenant_id)
    }
}

/// Authorization policy mapping verified peer identities (Subject CN, URI SAN,
/// or SPKI SHA-256) to allowed RPC operations and tenant IDs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerAuthzPolicy {
    pub peers: BTreeMap<String, PeerPermissions>,
}

impl PeerAuthzPolicy {
    /// Parse and validate a JSON peer authorization policy, rejecting unknown fields.
    ///
    /// # Errors
    /// Returns [`AuthzError::InvalidPolicy`] on malformed JSON, unknown fields,
    /// or invalid entries.
    pub fn from_json(bytes: &[u8]) -> Result<Self, AuthzError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| AuthzError::InvalidPolicy(e.to_string()))?;
        let obj = value
            .as_object()
            .ok_or_else(|| AuthzError::InvalidPolicy("policy must be a JSON object".into()))?;
        if obj.len() != 1 || !obj.contains_key("peers") {
            return Err(AuthzError::InvalidPolicy(
                "policy object must contain only `peers`".into(),
            ));
        }
        let peers_obj = obj["peers"]
            .as_object()
            .ok_or_else(|| AuthzError::InvalidPolicy("`peers` must be a JSON object".into()))?;
        let mut peers = BTreeMap::new();
        for (peer_id, entry) in peers_obj {
            peers.insert(peer_id.clone(), parse_peer_permissions(peer_id, entry)?);
        }
        let policy = Self { peers };
        policy.check()?;
        Ok(policy)
    }

    /// Serialize this policy to JSON bytes.
    ///
    /// # Errors
    /// Returns [`AuthzError::InvalidPolicy`] if serialization fails.
    pub fn to_json(&self) -> Result<Vec<u8>, AuthzError> {
        let mut peers_map = serde_json::Map::new();
        for (peer_id, perms) in &self.peers {
            let tenants: Vec<Value> = perms.tenants.iter().cloned().map(Value::String).collect();
            peers_map.insert(
                peer_id.clone(),
                serde_json::json!({
                    "can_issue": perms.can_issue,
                    "can_verify": perms.can_verify,
                    "tenants": tenants,
                }),
            );
        }
        serde_json::to_vec(&serde_json::json!({ "peers": peers_map }))
            .map_err(|e| AuthzError::InvalidPolicy(e.to_string()))
    }

    /// Validate that peer identifiers and tenant entries are non-empty.
    ///
    /// # Errors
    /// Returns [`AuthzError::InvalidPolicy`] on invalid entries.
    pub fn check(&self) -> Result<(), AuthzError> {
        for (peer_id, perms) in &self.peers {
            if peer_id.trim().is_empty() {
                return Err(AuthzError::InvalidPolicy(
                    "peer identifier cannot be empty".into(),
                ));
            }
            if perms.tenants.iter().any(|t| t.trim().is_empty()) {
                return Err(AuthzError::InvalidPolicy(format!(
                    "peer {peer_id} has an empty tenant entry"
                )));
            }
        }
        Ok(())
    }

    /// Look up permissions for `peer` by SPKI SHA-256, URI SAN, or Subject CN.
    #[must_use]
    pub fn lookup(&self, peer: &PeerIdentity) -> Option<&PeerPermissions> {
        if let Some(perms) = self
            .peers
            .get(&peer.spki_sha256)
            .or_else(|| self.peers.get(&format!("spki:{}", peer.spki_sha256)))
        {
            return Some(perms);
        }
        for uri in &peer.uri_sans {
            if let Some(perms) = self.peers.get(uri) {
                return Some(perms);
            }
        }
        peer.subject_cn.as_deref().and_then(|cn| {
            self.peers
                .get(cn)
                .or_else(|| self.peers.get(&format!("cn:{cn}")))
        })
    }

    /// Authorize `peer` for `op` and optional `tenant_id`.
    ///
    /// # Errors
    /// Returns [`AuthzError`] when the peer, operation, or tenant is denied.
    pub fn authorize(
        &self,
        peer: &PeerIdentity,
        op: RpcOperation,
        tenant_id: Option<&str>,
    ) -> Result<&PeerPermissions, AuthzError> {
        let perms = self.lookup(peer).ok_or(AuthzError::UnauthorizedPeer)?;
        if !perms.allows_operation(op) {
            return Err(AuthzError::OperationDenied);
        }
        if let Some(tenant) = tenant_id
            && !perms.allows_tenant(tenant)
        {
            return Err(AuthzError::TenantDenied(tenant.to_string()));
        }
        Ok(perms)
    }
}

/// Authorization and peer-certificate parsing failures.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthzError {
    #[error("invalid peer authz policy: {0}")]
    InvalidPolicy(String),
    #[error("client certificate required for mTLS authorization")]
    MissingClientCert,
    #[error("client certificate could not be parsed: {0}")]
    InvalidClientCert(String),
    #[error("peer identity is not authorized")]
    UnauthorizedPeer,
    #[error("peer is not permitted to perform operation")]
    OperationDenied,
    #[error("peer is not permitted for tenant {0}")]
    TenantDenied(String),
}

/// Extract the leaf [`PeerIdentity`] from a tonic request's TLS peer certs.
/// Returns `Ok(None)` when the connection has no TLS peer certs (plaintext).
///
/// # Errors
/// Returns [`AuthzError::MissingClientCert`] if `peer_certs()` is an empty
/// slice or [`AuthzError::InvalidClientCert`] if the leaf DER fails to parse.
pub fn peer_identity_from_request<T>(
    request: &Request<T>,
) -> Result<Option<PeerIdentity>, AuthzError> {
    let Some(certs) = request.peer_certs() else {
        return Ok(None);
    };
    let Some(leaf) = certs.first() else {
        return Err(AuthzError::MissingClientCert);
    };
    PeerIdentity::from_der(leaf.as_ref()).map(Some)
}

fn is_valid_caller_identity(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTITY_LEN
        && value.bytes().all(|byte| byte.is_ascii_graphic())
}

fn extract_subject_cn(cert: &Certificate) -> Option<String> {
    for rdn in &cert.tbs_certificate.subject.0 {
        for atv in rdn.0.iter() {
            if atv.oid == OID_COMMON_NAME
                && let Some(text) = decode_attr_string(atv)
            {
                return Some(text);
            }
        }
    }
    None
}

fn decode_attr_string(atv: &AttributeTypeAndValue) -> Option<String> {
    let raw = match atv.value.tag() {
        Tag::PrintableString => PrintableStringRef::try_from(&atv.value)
            .ok()
            .map(|s| s.as_str()),
        Tag::Utf8String => Utf8StringRef::try_from(&atv.value).ok().map(|s| s.as_str()),
        Tag::Ia5String => Ia5StringRef::try_from(&atv.value).ok().map(|s| s.as_str()),
        _ => None,
    };
    raw.map(ToString::to_string)
}

fn extract_uri_sans(cert: &Certificate) -> Result<Vec<String>, AuthzError> {
    let mut uris = Vec::new();
    let Some(extensions) = &cert.tbs_certificate.extensions else {
        return Ok(uris);
    };
    for ext in extensions {
        if ext.extn_id != OID_SUBJECT_ALT_NAME {
            continue;
        }
        let names = GeneralNames::from_der(ext.extn_value.as_bytes())
            .map_err(|e| AuthzError::InvalidClientCert(format!("SAN: {e}")))?;
        for name in names {
            if let GeneralName::UniformResourceIdentifier(uri) = name {
                uris.push(uri.as_str().to_string());
            }
        }
    }
    Ok(uris)
}

fn parse_peer_permissions(peer_id: &str, value: &Value) -> Result<PeerPermissions, AuthzError> {
    let obj = value.as_object().ok_or_else(|| {
        AuthzError::InvalidPolicy(format!("peer {peer_id} entry must be an object"))
    })?;
    for key in obj.keys() {
        if !matches!(key.as_str(), "can_issue" | "can_verify" | "tenants") {
            return Err(AuthzError::InvalidPolicy(format!(
                "peer {peer_id} has unknown field `{key}`"
            )));
        }
    }
    let can_issue = obj
        .get("can_issue")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            AuthzError::InvalidPolicy(format!("peer {peer_id} missing bool `can_issue`"))
        })?;
    let can_verify = obj
        .get("can_verify")
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            AuthzError::InvalidPolicy(format!("peer {peer_id} missing bool `can_verify`"))
        })?;
    let tenants_arr = obj
        .get("tenants")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            AuthzError::InvalidPolicy(format!("peer {peer_id} missing array `tenants`"))
        })?;
    let mut tenants = BTreeSet::new();
    for item in tenants_arr {
        let tenant = item.as_str().ok_or_else(|| {
            AuthzError::InvalidPolicy(format!("peer {peer_id} tenant must be a string"))
        })?;
        tenants.insert(tenant.to_string());
    }
    Ok(PeerPermissions {
        can_issue,
        can_verify,
        tenants,
    })
}
