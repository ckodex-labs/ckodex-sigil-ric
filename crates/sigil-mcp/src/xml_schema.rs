use crate::types::ResponseSchema;
use std::collections::HashSet;

const MAX_XML_DEPTH: usize = 128;

pub(crate) fn validate_xml_schema(response: &str, schema: &ResponseSchema) -> bool {
    let input = response.strip_prefix('\u{FEFF}').unwrap_or(response);
    if input.chars().any(|ch| !is_valid_xml_char(ch as u32)) {
        return false;
    }
    let mut parser = XmlParser {
        input,
        pos: 0,
        stack: Vec::new(),
        direct_children: Vec::new(),
        saw_root: false,
    };
    if !parser.parse_document() {
        return false;
    }
    let has_required = schema
        .required_fields
        .iter()
        .all(|req| parser.direct_children.iter().any(|c| c == req));
    if !has_required {
        return false;
    }
    if !schema.allow_additional {
        return parser
            .direct_children
            .iter()
            .all(|c| schema.required_fields.iter().any(|req| req == c));
    }
    true
}

struct XmlParser<'a> {
    input: &'a str,
    pos: usize,
    stack: Vec<&'a str>,
    direct_children: Vec<String>,
    saw_root: bool,
}

impl<'a> XmlParser<'a> {
    fn rest(&self) -> &'a str {
        &self.input[self.pos..]
    }

    fn skip_ws(&mut self) {
        let len = self
            .rest()
            .bytes()
            .take_while(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        self.pos += len;
    }

    fn require_ws(&mut self) -> bool {
        let before = self.pos;
        self.skip_ws();
        self.pos > before
    }

    fn consume_eq(&mut self) -> bool {
        self.skip_ws();
        if !self.rest().starts_with('=') {
            return false;
        }
        self.pos += 1;
        self.skip_ws();
        true
    }

    fn read_quoted(&mut self) -> Option<&'a str> {
        let quote = self.rest().bytes().next()?;
        if quote != b'\'' && quote != b'"' {
            return None;
        }
        self.pos += 1;
        let end = self.rest().bytes().position(|b| b == quote)?;
        let val = &self.rest()[..end];
        self.pos += end + 1;
        Some(val)
    }

    fn consume_xml_decl(&mut self) -> bool {
        self.pos += 5; // "<?xml"
        if !self.require_ws() || !self.rest().starts_with("version") {
            return false;
        }
        self.pos += 7;
        if !self.consume_eq() {
            return false;
        }
        let Some(ver) = self.read_quoted() else {
            return false;
        };
        if !ver.starts_with("1.") || ver.len() <= 2 || !ver[2..].bytes().all(|b| b.is_ascii_digit())
        {
            return false;
        }
        let mut had_ws = self.require_ws();
        if had_ws && self.rest().starts_with("encoding") {
            self.pos += 8;
            if !self.consume_eq() || !self.read_quoted().is_some_and(is_valid_enc_name) {
                return false;
            }
            had_ws = self.require_ws();
        }
        if had_ws && self.rest().starts_with("standalone") {
            self.pos += 10;
            if !self.consume_eq() || !self.read_quoted().is_some_and(|s| s == "yes" || s == "no") {
                return false;
            }
            self.skip_ws();
        }
        if !self.rest().starts_with("?>") {
            return false;
        }
        self.pos += 2;
        true
    }

    fn parse_document(&mut self) -> bool {
        if self.input.starts_with("<?xml")
            && self
                .input
                .as_bytes()
                .get(5)
                .is_some_and(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            && !self.consume_xml_decl()
        {
            return false;
        }
        while self.pos < self.input.len() {
            if self.stack.is_empty() {
                self.skip_ws();
                if self.pos >= self.input.len() {
                    break;
                }
                if !self.rest().starts_with('<') {
                    return false;
                }
            }
            if !self.step() {
                return false;
            }
        }
        self.saw_root && self.stack.is_empty()
    }

    fn step(&mut self) -> bool {
        let rest = self.rest();
        if let Some(after) = rest.find('<') {
            if after > 0 {
                let text = &rest[..after];
                if self.stack.is_empty() || text.contains("]]>") || !validate_xml_references(text) {
                    return false;
                }
                self.pos += after;
            }
            self.parse_markup()
        } else {
            if self.stack.is_empty() || rest.contains("]]>") || !validate_xml_references(rest) {
                return false;
            }
            self.pos = self.input.len();
            true
        }
    }

    fn parse_markup(&mut self) -> bool {
        let rest = self.rest();
        if rest.starts_with("<!--") {
            return self.consume_comment();
        }
        if rest.starts_with("<![CDATA[") {
            return self.consume_cdata();
        }
        if rest.starts_with("<?") {
            return self.consume_pi();
        }
        if rest.starts_with("<!") {
            return false;
        }
        if rest.starts_with("</") {
            return self.consume_end_tag();
        }
        self.consume_start_tag()
    }

    fn consume_comment(&mut self) -> bool {
        let body = &self.rest()[4..];
        let Some(end) = body.find("-->") else {
            return false;
        };
        if body[..end].contains("--") || body[..end].ends_with('-') {
            return false;
        }
        self.pos += 4 + end + 3;
        true
    }

    fn consume_cdata(&mut self) -> bool {
        if self.stack.is_empty() {
            return false;
        }
        let body = &self.rest()[9..];
        let Some(end) = body.find("]]>") else {
            return false;
        };
        self.pos += 9 + end + 3;
        true
    }

    fn consume_pi(&mut self) -> bool {
        self.pos += 2;
        let Some(name) = self.read_name() else {
            return false;
        };
        if name.eq_ignore_ascii_case("xml") {
            return false;
        }
        if !self.rest().starts_with("?>") && !self.require_ws() {
            return false;
        }
        let Some(end) = self.rest().find("?>") else {
            return false;
        };
        self.pos += end + 2;
        true
    }

    fn consume_end_tag(&mut self) -> bool {
        self.pos += 2;
        let Some(name) = self.read_name() else {
            return false;
        };
        self.skip_ws();
        if !self.rest().starts_with('>') {
            return false;
        }
        self.pos += 1;
        self.stack.pop() == Some(name)
    }

    fn consume_start_tag(&mut self) -> bool {
        if self.stack.is_empty() && self.saw_root {
            return false;
        }
        self.pos += 1;
        let Some(name) = self.read_name() else {
            return false;
        };
        let Some(self_closing) = self.consume_attributes() else {
            return false;
        };
        if self.stack.is_empty() {
            self.saw_root = true;
        } else if self.stack.len() == 1 {
            self.direct_children.push(name.to_string());
        }
        if !self_closing {
            if self.stack.len() >= MAX_XML_DEPTH {
                return false;
            }
            self.stack.push(name);
        }
        true
    }

    fn consume_attributes(&mut self) -> Option<bool> {
        let mut seen = HashSet::new();
        loop {
            let before = self.pos;
            self.skip_ws();
            if self.rest().starts_with("/>") {
                self.pos += 2;
                return Some(true);
            }
            if self.rest().starts_with('>') {
                self.pos += 1;
                return Some(false);
            }
            if self.pos == before {
                return None;
            }
            let attr_name = self.read_name()?;
            if !seen.insert(attr_name) {
                return None;
            }
            self.skip_ws();
            if !self.rest().starts_with('=') {
                return None;
            }
            self.pos += 1;
            self.skip_ws();
            self.consume_attr_value()?;
        }
    }

    fn consume_attr_value(&mut self) -> Option<()> {
        let quote = self.rest().bytes().next()?;
        if quote != b'\'' && quote != b'"' {
            return None;
        }
        self.pos += 1;
        let rest = self.rest();
        let end = rest.bytes().position(|b| b == quote)?;
        let value = &rest[..end];
        if value.contains('<') || !validate_xml_references(value) {
            return None;
        }
        self.pos += end + 1;
        Some(())
    }

    fn read_name(&mut self) -> Option<&'a str> {
        let mut chars = self.rest().char_indices();
        let (_, first) = chars.next()?;
        if !is_name_start(first) {
            return None;
        }
        let mut end = first.len_utf8();
        for (idx, ch) in chars {
            if !is_name_char(ch) {
                break;
            }
            end = idx + ch.len_utf8();
        }
        let name = &self.rest()[..end];
        self.pos += end;
        Some(name)
    }
}

fn is_name_start(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x3A
            | 0x41..=0x5A
            | 0x5F
            | 0x61..=0x7A
            | 0xC0..=0xD6
            | 0xD8..=0xF6
            | 0xF8..=0x2FF
            | 0x370..=0x37D
            | 0x37F..=0x1FFF
            | 0x200C..=0x200D
            | 0x2070..=0x218F
            | 0x2C00..=0x2FEF
            | 0x3001..=0xD7FF
            | 0xF900..=0xFDCF
            | 0xFDF0..=0xFFFD
            | 0x10000..=0xEFFFF
    )
}

fn is_name_char(ch: char) -> bool {
    let cp = ch as u32;
    is_name_start(ch)
        || matches!(
            cp,
            0x2D | 0x2E | 0x30..=0x39 | 0xB7 | 0x0300..=0x036F | 0x203F..=0x2040
        )
}

fn is_valid_xml_char(cp: u32) -> bool {
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

fn is_valid_enc_name(enc: &str) -> bool {
    enc.eq_ignore_ascii_case("utf-8")
}

fn validate_xml_references(text: &str) -> bool {
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return false;
        };
        let entity = &after_amp[..semi];
        let valid = match entity {
            "amp" | "lt" | "gt" | "apos" | "quot" => true,
            _ if entity.starts_with("#x") && entity.len() > 2 => {
                let hex = &entity[2..];
                hex.bytes().all(|b| b.is_ascii_hexdigit())
                    && u32::from_str_radix(hex, 16).is_ok_and(is_valid_xml_char)
            }
            _ if entity.starts_with('#') && entity.len() > 1 => {
                let dec = &entity[1..];
                dec.bytes().all(|b| b.is_ascii_digit())
                    && dec.parse::<u32>().is_ok_and(is_valid_xml_char)
            }
            _ => false,
        };
        if !valid {
            return false;
        }
        rest = &after_amp[semi + 1..];
    }
    true
}
