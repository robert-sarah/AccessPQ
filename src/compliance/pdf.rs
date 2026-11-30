//! A minimal PDF writer.
//!
//! AccessPQ generates its compliance reports as PDF. Rather than pulling a
//! full document library, this module writes a valid PDF 1.4 file with the
//! base 14 fonts, which is enough for a text report and keeps the dependency
//! tree small and auditable.

/// A PDF document.
pub struct Pdf {
    pages: Vec<Page>,
}

/// A single page.
struct Page {
    /// The lines of text.
    lines: Vec<Line>,
}

/// A line of text.
struct Line {
    text: String,
    size: f64,
    bold: bool,
    y: f64,
}

impl Page {
    /// Create an empty page.
    fn new() -> Self {
        Page { lines: Vec::new() }
    }

    /// Add a line of text.
    fn text(&mut self, text: impl Into<String>, size: f64, bold: bool, y: f64) {
        self.lines.push(Line {
            text: text.into(),
            size,
            bold,
            y,
        });
    }
}

impl Default for Pdf {
    fn default() -> Self {
        Self::new()
    }
}

impl Pdf {
    /// Create an empty document.
    pub fn new() -> Self {
        Pdf { pages: Vec::new() }
    }

    /// Start a new page.
    pub fn page(&mut self) {
        self.pages.push(Page::new());
    }

    /// Add a line of text on the current page.
    pub fn line(&mut self, text: impl Into<String>, size: f64, bold: bool, y: f64) {
        if self.pages.is_empty() {
            self.page();
        }
        if let Some(page) = self.pages.last_mut() {
            page.text(text, size, bold, y);
        }
    }

    /// Add a title.
    pub fn title(&mut self, text: impl Into<String>) {
        self.line(text, 18.0, true, 780.0);
    }

    /// Add a section heading.
    pub fn heading(&mut self, text: impl Into<String>) {
        self.line(text, 13.0, true, 750.0);
    }

    /// Add a paragraph.
    pub fn paragraph(&mut self, text: impl Into<String>) {
        self.line(text, 10.0, false, 730.0);
    }

    /// Add a monospaced line.
    pub fn code(&mut self, text: impl Into<String>) {
        self.line(text, 9.0, false, 710.0);
    }

    /// Render the document as a PDF file.
    pub fn render(&self) -> Vec<u8> {
        let mut objects: Vec<Vec<u8>> = Vec::new();
        let mut page_ids = Vec::new();

        // 1: catalogue, 2: pages, 3: font, 4: bold font
        let page_object_start = 5;

        for (index, page) in self.pages.iter().enumerate() {
            let content_id = page_object_start + page_ids.len() * 2;
            let page_id = content_id + 1;
            page_ids.push(page_id);

            let mut content = String::from("BT\n");
            for line in &page.lines {
                let font = if line.bold { "/F2" } else { "/F1" };
                content.push_str(&format!(
                    "{font} {} Tf\n1 0 0 1 56 {} Tm\n({}) Tj\n",
                    line.size,
                    line.y,
                    escape_pdf_text(&line.text)
                ));
            }
            content.push_str("ET\n");

            let content_object = format!(
                "<< /Length {} >>\nstream\n{content}endstream",
                content.len()
            );
            objects.push(content_object.into_bytes());
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {content_id} 0 R >>"
                )
                .into_bytes(),
            );
            let _ = index;
        }

        let mut pdf = Vec::new();
        pdf.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets = Vec::new();
        let write_object = |pdf: &mut Vec<u8>, offsets: &mut Vec<usize>, id: usize, body: &[u8]| {
            offsets.push(pdf.len());
            pdf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
            pdf.extend_from_slice(body);
            pdf.extend_from_slice(b"\nendobj\n");
        };

        write_object(
            &mut pdf,
            &mut offsets,
            1,
            b"<< /Type /Catalog /Pages 2 0 R >>",
        );

        let kids: Vec<String> = page_ids.iter().map(|id| format!("{id} 0 R")).collect();
        write_object(
            &mut pdf,
            &mut offsets,
            2,
            format!(
                "<< /Type /Pages /Kids [{}] /Count {} >>",
                kids.join(" "),
                page_ids.len()
            )
            .as_bytes(),
        );
        write_object(
            &mut pdf,
            &mut offsets,
            3,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        );
        write_object(
            &mut pdf,
            &mut offsets,
            4,
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
        );

        for (index, object) in objects.iter().enumerate() {
            write_object(&mut pdf, &mut offsets, page_object_start + index, object);
        }

        let xref_offset = pdf.len();
        let count = offsets.len() + 1;
        pdf.extend_from_slice(format!("xref\n0 {count}\n").as_bytes());
        pdf.extend_from_slice(b"0000000000 65535 f \n");
        for offset in &offsets {
            pdf.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        pdf.extend_from_slice(
            format!("trailer\n<< /Size {count} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n")
                .as_bytes(),
        );
        pdf
    }
}

/// Escape the characters that are special in a PDF literal string.
fn escape_pdf_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c.is_ascii_graphic() || c == ' ' => out.push(c),
            c => {
                // Non ASCII characters are written as octal escapes.
                let mut buffer = [0u8; 4];
                for byte in c.encode_utf8(&mut buffer).as_bytes() {
                    out.push_str(&format!("\\{byte:03o}"));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_document_has_a_valid_header_and_trailer() {
        let mut pdf = Pdf::new();
        pdf.title("AccessPQ compliance report");
        pdf.paragraph("Everything is fine.");
        let bytes = pdf.render();

        assert!(bytes.starts_with(b"%PDF-1.4"));
        assert!(bytes.ends_with(b"%%EOF\n"));
        assert!(bytes.windows(4).any(|w| w == b"xref"));
        assert!(bytes.windows(7).any(|w| w == b"trailer"));
    }

    #[test]
    fn special_characters_are_escaped() {
        assert_eq!(escape_pdf_text("a(b)c\\d"), "a\\(b\\)c\\\\d");
    }
}
