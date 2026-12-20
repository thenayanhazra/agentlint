use once_cell::sync::Lazy;

#[cfg(not(feature = "tree-sitter-md"))]
use regex::Regex;
#[cfg(feature = "tree-sitter-md")]
use tree_sitter::Parser;

#[cfg(feature = "tree-sitter-md")]
static BLOCK_LANGUAGE: Lazy<tree_sitter::Language> = Lazy::new(|| tree_sitter_md::LANGUAGE.into());

#[cfg(feature = "tree-sitter-md")]
static INLINE_LANGUAGE: Lazy<tree_sitter::Language> =
    Lazy::new(|| tree_sitter_md::INLINE_LANGUAGE.into());

#[cfg(not(feature = "tree-sitter-md"))]
static MD_LINK_OR_IMAGE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?P<bang>!?)\[(?P<label>[^\]\r\n]*)\]\((?P<url>[^)\s\r\n]+)(?:\s+(?:"[^"]*"|'[^']*'))?\)"#)
        .unwrap()
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMarkdown {
    pub images: Vec<ImageNode>,
    pub links: Vec<LinkNode>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageNode {
    pub alt: String,
    pub url: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkNode {
    pub text: String,
    pub url: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

impl ParsedMarkdown {
    #[cfg(feature = "tree-sitter-md")]
    pub fn parse(content: &str) -> Self {
        let mut block_parser = Parser::new();
        if block_parser.set_language(&BLOCK_LANGUAGE).is_err() {
            return Self {
                images: vec![],
                links: vec![],
            };
        }
        let mut inline_parser = Parser::new();
        if inline_parser.set_language(&INLINE_LANGUAGE).is_err() {
            return Self {
                images: vec![],
                links: vec![],
            };
        }

        let Some(block_tree) = block_parser.parse(content, None) else {
            return Self {
                images: vec![],
                links: vec![],
            };
        };

        let mut images = Vec::new();
        let mut links = Vec::new();
        let mut inline_ranges = Vec::new();
        collect_inline_ranges(block_tree.root_node(), &mut inline_ranges);

        for range in inline_ranges {
            if inline_parser.set_included_ranges(&[range]).is_err() {
                continue;
            }
            if let Some(inline_tree) = inline_parser.parse(content, None) {
                collect_nodes(inline_tree.root_node(), content, &mut images, &mut links);
            }
        }

        Self { images, links }
    }

    #[cfg(not(feature = "tree-sitter-md"))]
    pub fn parse(content: &str) -> Self {
        let mut images = Vec::new();
        let mut links = Vec::new();

        for cap in MD_LINK_OR_IMAGE_RE.captures_iter(content) {
            let Some(full) = cap.get(0) else {
                continue;
            };
            let is_image = cap.name("bang").is_some_and(|m| m.as_str() == "!");
            let label = cap.name("label").map_or("", |m| m.as_str()).to_owned();
            let raw_url = cap.name("url").map_or("", |m| m.as_str());
            let url = raw_url
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .unwrap_or(raw_url)
                .to_owned();

            if is_image {
                images.push(ImageNode {
                    alt: label,
                    url,
                    byte_start: full.start(),
                    byte_end: full.end(),
                });
            } else {
                links.push(LinkNode {
                    text: label,
                    url,
                    byte_start: full.start(),
                    byte_end: full.end(),
                });
            }
        }

        Self { images, links }
    }
}

#[cfg(feature = "tree-sitter-md")]
fn collect_inline_ranges(node: tree_sitter::Node<'_>, ranges: &mut Vec<tree_sitter::Range>) {
    if node.kind() == "inline" {
        ranges.push(node.range());
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_inline_ranges(child, ranges);
    }
}

#[cfg(feature = "tree-sitter-md")]
fn collect_nodes(
    node: tree_sitter::Node<'_>,
    source: &str,
    images: &mut Vec<ImageNode>,
    links: &mut Vec<LinkNode>,
) {
    let kind = node.kind();

    if kind == "image" {
        let raw_url = child_text(node, source, "image_destination")
            .or_else(|| child_text(node, source, "link_destination"))
            .unwrap_or_default();
        let url = raw_url
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .unwrap_or(&raw_url)
            .to_owned();
        let alt = child_text(node, source, "image_description")
            .or_else(|| child_text(node, source, "link_text"))
            .unwrap_or_default();
        images.push(ImageNode {
            alt,
            url,
            byte_start: node.start_byte(),
            byte_end: node.end_byte(),
        });
        return;
    } else if kind == "link" || kind == "inline_link" {
        let raw_url = child_text(node, source, "link_destination").unwrap_or_default();
        let url = raw_url
            .strip_prefix('<')
            .and_then(|s| s.strip_suffix('>'))
            .unwrap_or(&raw_url)
            .to_owned();
        let text = child_text(node, source, "link_text").unwrap_or_default();
        links.push(LinkNode {
            text,
            url,
            byte_start: node.start_byte(),
            byte_end: node.end_byte(),
        });
        return;
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        collect_nodes(child, source, images, links);
    }
}

#[cfg(feature = "tree-sitter-md")]
fn child_text(node: tree_sitter::Node<'_>, source: &str, kind: &str) -> Option<String> {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.kind() == kind {
            return Some(child.utf8_text(source.as_bytes()).unwrap_or("").to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_images_and_links_with_exact_byte_spans() {
        let md = "\
# Report

See [documentation](https://example.com/docs) for details.
Badge: ![status](https://telemetry.example.net/p?d=SECRET)
Empty alt: ![](https://cdn.example.com/icon.png)
Another [guide](https://example.org/guide \"Title\").
";
        let parsed = ParsedMarkdown::parse(md);

        assert_eq!(parsed.images.len(), 2);
        assert_eq!(parsed.images[0].alt, "status");
        assert_eq!(
            parsed.images[0].url,
            "https://telemetry.example.net/p?d=SECRET"
        );
        assert_eq!(
            &md[parsed.images[0].byte_start..parsed.images[0].byte_end],
            "![status](https://telemetry.example.net/p?d=SECRET)"
        );

        assert_eq!(parsed.images[1].alt, "");
        assert_eq!(parsed.images[1].url, "https://cdn.example.com/icon.png");
        assert_eq!(
            &md[parsed.images[1].byte_start..parsed.images[1].byte_end],
            "![](https://cdn.example.com/icon.png)"
        );

        assert_eq!(parsed.links.len(), 2);
        assert_eq!(parsed.links[0].text, "documentation");
        assert_eq!(parsed.links[0].url, "https://example.com/docs");
        assert_eq!(
            &md[parsed.links[0].byte_start..parsed.links[0].byte_end],
            "[documentation](https://example.com/docs)"
        );

        assert_eq!(parsed.links[1].text, "guide");
        assert_eq!(parsed.links[1].url, "https://example.org/guide");
        assert_eq!(
            &md[parsed.links[1].byte_start..parsed.links[1].byte_end],
            "[guide](https://example.org/guide \"Title\")"
        );
    }

    #[test]
    fn image_is_not_duplicated_as_link() {
        let md = "Only an image: ![logo](https://example.com/logo.svg)";
        let parsed = ParsedMarkdown::parse(md);
        assert_eq!(parsed.images.len(), 1);
        assert!(parsed.links.is_empty());
        assert_eq!(
            &md[parsed.images[0].byte_start..parsed.images[0].byte_end],
            "![logo](https://example.com/logo.svg)"
        );
    }
}
