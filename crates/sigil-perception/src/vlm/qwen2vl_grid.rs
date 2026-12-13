//! Grid calculation, placeholder expansion, and request ID stream encoding
//! for [`Qwen2VlInterpreter`].

use super::{
    IdStream, InterpreterError, MAX_IMAGE_PLACEHOLDERS, MAX_REQUEST_TEXT_BYTES, Part,
    Qwen2VlInterpreter, sha384_hex,
};
use crate::preprocess::{PreprocessorProfile, ProfileSpec, ResizeRule};

impl Qwen2VlInterpreter {
    /// True when a preprocessor profile resizes and patches exactly as this
    /// interpreter's processor config declares.
    #[must_use]
    pub fn matches_profile(&self, profile: &PreprocessorProfile) -> bool {
        let p = self.processor;
        let ProfileSpec::Image {
            resize:
                ResizeRule::SmartResize {
                    factor,
                    min_pixels,
                    max_pixels,
                },
            patching: Some(patching),
            ..
        } = &profile.spec
        else {
            return false;
        };
        p.patch_size > 0
            && p.merge_size > 0
            && p.patch_size.checked_mul(p.merge_size) == Some(*factor)
            && *min_pixels == p.min_pixels
            && *max_pixels == p.max_pixels
            && patching.patch_size == p.patch_size
            && patching.temporal_patch_size == p.temporal_patch_size
            && patching.merge_size == p.merge_size
            && patching.image_mean == p.image_mean
            && patching.image_std == p.image_std
    }

    /// The grid of an image under a profile: its view size from the
    /// profile's resize rule, then `[1, h/p, w/p]`. The profile must patch
    /// exactly as this interpreter's processor config declares.
    ///
    /// # Errors
    /// `ProfileMismatch`, `ImageDecode`, or `Grid` when the profile has
    /// no view of this size.
    pub fn image_grid(
        &self,
        profile: &PreprocessorProfile,
        image: &[u8],
    ) -> Result<[u64; 3], InterpreterError> {
        if !self.matches_profile(profile) {
            return Err(InterpreterError::ProfileMismatch(profile.name.clone()));
        }
        let (width, height) = image::ImageReader::new(std::io::Cursor::new(image))
            .with_guessed_format()
            .ok()
            .and_then(|reader| reader.into_dimensions().ok())
            .ok_or(InterpreterError::ImageDecode)?;
        let (view_width, view_height) = profile
            .output_size(u64::from(width), u64::from(height))
            .ok_or(InterpreterError::Grid([
                0,
                u64::from(height),
                u64::from(width),
            ]))?;
        Ok(self.grid_for_view(view_width, view_height))
    }

    /// The still-image grid `[1, h/p, w/p]` for a view of this size.
    #[must_use]
    pub fn grid_for_view(&self, view_width: u64, view_height: u64) -> [u64; 3] {
        let p = self.processor.patch_size;
        if p == 0 {
            return [0, 0, 0];
        }
        [1, view_height / p, view_width / p]
    }

    /// Placeholder tokens for one image: `t·h·w / merge²`, as transformers'
    /// `Qwen2VLProcessor.replace_image_token` computes it.
    ///
    /// # Errors
    /// `Grid` when the grid overflows, is empty, exceeds
    /// [`MAX_IMAGE_PLACEHOLDERS`], or is not a whole number of merges.
    pub fn placeholders(&self, grid_thw: [u64; 3]) -> Result<u64, InterpreterError> {
        let merge = self
            .processor
            .merge_size
            .checked_mul(self.processor.merge_size)
            .filter(|&m| m > 0)
            .ok_or(InterpreterError::Grid(grid_thw))?;
        let cells = grid_thw
            .iter()
            .try_fold(1u64, |acc, &d| acc.checked_mul(d))
            .ok_or(InterpreterError::Grid(grid_thw))?;
        if cells == 0 || !cells.is_multiple_of(merge) {
            return Err(InterpreterError::Grid(grid_thw));
        }
        let count = cells / merge;
        if count > MAX_IMAGE_PLACEHOLDERS {
            return Err(InterpreterError::Grid(grid_thw));
        }
        Ok(count)
    }

    /// The token IDs one image contributes:
    /// `<|vision_start|>`, the placeholders, `<|vision_end|>`.
    ///
    /// # Errors
    /// As [`Self::placeholders`].
    pub fn image_stream(&self, grid_thw: [u64; 3]) -> Result<Vec<u32>, InterpreterError> {
        let count = usize::try_from(self.placeholders(grid_thw)?)
            .map_err(|_| InterpreterError::Grid(grid_thw))?;
        let total = count
            .checked_add(2)
            .ok_or(InterpreterError::Grid(grid_thw))?;
        let mut ids = Vec::with_capacity(total);
        ids.push(self.vision_start);
        ids.resize(count + 1, self.image_pad);
        ids.push(self.vision_end);
        Ok(ids)
    }

    /// SHA-384 over one image's stream as little-endian `u32` IDs.
    ///
    /// # Errors
    /// As [`Self::placeholders`].
    pub fn placeholder_stream_digest(
        &self,
        grid_thw: [u64; 3],
    ) -> Result<String, InterpreterError> {
        Ok(ids_sha384(&self.image_stream(grid_thw)?))
    }

    /// The exact ID stream the pinned template, processor and tokenizer
    /// produce for a request. The pinned `chat_template.json` renders an
    /// image part as `<|vision_start|><|image_pad|><|vision_end|>` and a text
    /// part as its text; this implements that template only, and its digest
    /// pin keeps any other template from loading. Adjacent text parts concatenate before
    /// encoding, as the template renders them. Text that contains a
    /// special-token literal is refused: Hugging Face would turn it into a
    /// control ID such as an image placeholder.
    ///
    /// # Errors
    /// `SpecialTokenInText`, `TooLarge`, `Grid`, or a tokenizer error.
    pub fn encode_request(&self, parts: &[Part<'_>]) -> Result<IdStream, InterpreterError> {
        let text_bytes = parts.iter().try_fold(0usize, |acc, part| match part {
            Part::Text(text) => acc
                .checked_add(text.len())
                .ok_or(InterpreterError::TooLarge),
            Part::Image { .. } => Ok(acc),
        })?;
        if text_bytes > MAX_REQUEST_TEXT_BYTES {
            return Err(InterpreterError::TooLarge);
        }
        let mut total_placeholders = 0u64;
        for part in parts {
            if let Part::Image { grid_thw } = part {
                let count = self.placeholders(*grid_thw)?;
                total_placeholders = total_placeholders
                    .checked_add(count)
                    .filter(|&sum| sum <= MAX_IMAGE_PLACEHOLDERS)
                    .ok_or(InterpreterError::Grid(*grid_thw))?;
            }
        }
        let mut stream = IdStream {
            ids: Vec::new(),
            placeholders: Vec::new(),
        };
        let mut text = String::new();
        for part in parts {
            match part {
                Part::Text(piece) => text.push_str(piece),
                Part::Image { grid_thw } => {
                    self.flush_text(&mut text, &mut stream.ids)?;
                    stream.placeholders.push(self.placeholders(*grid_thw)?);
                    stream.ids.extend(self.image_stream(*grid_thw)?);
                }
            }
        }
        self.flush_text(&mut text, &mut stream.ids)?;
        Ok(stream)
    }

    fn flush_text(&self, text: &mut String, ids: &mut Vec<u32>) -> Result<(), InterpreterError> {
        if let Some(literal) = self.bpe.added_token_in(text) {
            return Err(InterpreterError::SpecialTokenInText(literal.to_string()));
        }
        ids.extend(self.bpe.encode(text)?);
        text.clear();
        Ok(())
    }
}

/// SHA-384 over IDs as little-endian `u32`.
#[must_use]
pub fn ids_sha384(ids: &[u32]) -> String {
    let bytes: Vec<u8> = ids.iter().flat_map(|id| id.to_le_bytes()).collect();
    sha384_hex(&bytes)
}
