use fdt::parsing::Panic;
use fdt::parsing::unaligned::UnalignedParser;
use fdt::{Fdt, FdtError};
use serde::{Deserialize, Serialize};

/// Size of an FDT token (`FDT_BEGIN_NODE`, `FDT_PROP`, ...) and of the property `len` and `nameoff` fields
const FDT_CELL_SIZE: usize = 4;

/// The kind of FIT image field an [`OffsetInfo`] points to
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub enum NodeType {
    Node,
    PropertyLength,
    PropertyNameOff,
    PropertyValue
}

/// A FIT image field: the block it belongs to, its offset from the start of the image, its length and its kind.
/// It is owned (not borrowed from the image), because it is stored in the testcases' metadata
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OffsetInfo {
    /// The node name ("name@unit-address") for [`NodeType::Node`], the property name otherwise
    pub node_name: String, 
    pub prop_name: String,
    pub offset: usize,
    pub length: usize,
    pub node_type: NodeType
}

/// The fields of a FIT image that the fuzzer can overwrite with its inputs
pub struct FitImage {
    offsets: Vec<OffsetInfo>
}

impl FitImage {
    /// Keep the (offset from the start of the image, length) of these fields of `node` and of all its descendants:
    /// - the name of every node, which follows its `FDT_BEGIN_NODE` token
    /// - the `len`, `nameoff` and value of every property, which follow its `FDT_PROP` token
    ///
    /// A node's fields are pushed before its children's, so the fields are in image order
    fn walk_node_tree<'a>(node: fdt::nodes::Node<'a, (UnalignedParser<'a>, Panic)>, offsets: &mut Vec<OffsetInfo>) {
        // FDT_BEGIN_NODE | name ("name@unit-address", NUL terminated)
        let name = node.name();
        let name_len = match (name.name, name.unit_address) {
            // The root node name is reported as "/", but it is empty in the image
            ("/", None) => 0,
            (name, None) => name.len(),
            (name, Some(unit_address)) => name.len() + 1 + unit_address.len(),
        };
        offsets.push(
            OffsetInfo {
                node_name: name.to_string(),
                prop_name: "".to_string(),
                offset: node.offset() + FDT_CELL_SIZE,
                length: name_len,
                node_type: NodeType::Node
            }
        );

        // FDT_PROP | len | nameoff | value
        for prop in node.properties().iter() {
            offsets.push(
                OffsetInfo {
                    node_name: name.to_string(),
                    prop_name: prop.name.to_string(),
                    offset: prop.offset + FDT_CELL_SIZE,
                    length: FDT_CELL_SIZE,
                    node_type: NodeType::PropertyLength
                }
            );

            offsets.push(
                OffsetInfo {
                    node_name: name.to_string(),
                    prop_name: prop.name.to_string(),
                    offset: prop.offset + 2 * FDT_CELL_SIZE,
                    length: FDT_CELL_SIZE,
                    node_type: NodeType::PropertyNameOff
                }
            );

            offsets.push(
                OffsetInfo {
                    node_name: name.to_string(),
                    prop_name: prop.name.to_string(),
                    offset: prop.offset + 3 * FDT_CELL_SIZE,
                    length: prop.value.len(),
                    node_type: NodeType::PropertyValue
                }
            );
        }

        for child in node.children() {
            FitImage::walk_node_tree(child, offsets);
        }
    }

    /// Parse the FIT image and keep the fields that the fuzzer can overwrite (see [`FitImage::walk_node_tree`]).
    /// Empty fields (the root node name, properties without a value) are skipped
    pub fn new(bytes: &[u8]) -> Result<Self, FdtError> {
        let fdt = Fdt::new_unaligned(bytes)?;
        let mut offsets = Vec::new();
        FitImage::walk_node_tree(fdt.find_node("/").unwrap(), &mut offsets);
        offsets.retain(|offset_info| offset_info.length > 0);

        Ok(FitImage { offsets })
    }

    pub fn get_offs(&self) -> &[OffsetInfo] {
        &self.offsets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_fit_image() -> Vec<u8> {
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/corpus/linux_image/fit.itb")).unwrap()
    }

    #[test]
    fn fields_have_their_prop_name_and_are_in_image_order() {
        let bytes = repo_fit_image();
        let fields = FitImage::new(&bytes).unwrap().get_offs().to_vec();

        // The root node's properties are fields too
        let root_description = fields.iter()
            .find(|f| f.prop_name == "description" && f.node_type == NodeType::PropertyValue)
            .unwrap();
        assert_eq!(&bytes[root_description.offset..][..root_description.length], b"Image for Linux Kernel\0");

        for field in &fields {
            if field.prop_name.is_empty(){
                assert!(!field.node_name.is_empty());
            }
            // A node name field holds the node name itself
            if field.node_type == NodeType::Node {
                assert_eq!(&bytes[field.offset..][..field.length], field.node_name.as_bytes());
            }
        }
        assert!(fields.iter().any(|f| f.node_name == "kernel" && f.node_type == NodeType::Node));
        assert!(fields.windows(2).all(|w| w[0].offset < w[1].offset));
    }

    fn be_u32(bytes: &[u8], offset: usize) -> usize {
        u32::from_be_bytes(bytes[offset..][..FDT_CELL_SIZE].try_into().unwrap()) as usize
    }

    #[test]
    fn property_len_and_nameoff_fields_describe_their_property() {
        let bytes = repo_fit_image();
        let fields = FitImage::new(&bytes).unwrap().get_offs().to_vec();
        // off_dt_strings, from the FDT header
        let strings_block = be_u32(&bytes, 12);

        for field in &fields {
            match field.node_type {
                NodeType::PropertyLength => {
                    // Empty values are not fields, so only a non zero len has a value field right after nameoff
                    let len = be_u32(&bytes, field.offset);
                    let value = fields.iter().find(|f| f.node_type == NodeType::PropertyValue && f.offset == field.offset + 2 * FDT_CELL_SIZE);
                    assert_eq!(value.map_or(0, |v| v.length), len, "{field:?}");
                }
                NodeType::PropertyNameOff => {
                    let name = &bytes[strings_block + be_u32(&bytes, field.offset)..];
                    let name = &name[..name.iter().position(|b| *b == 0).unwrap()];
                    assert_eq!(name, field.prop_name.as_bytes(), "{field:?}");
                }
                _ => {}
            }
        }
    }

    #[test]
    fn fields_stay_inside_the_image() {
        let bytes = repo_fit_image();
        for field in FitImage::new(&bytes).unwrap().get_offs() {
            assert!(field.length > 0 && field.offset + field.length <= bytes.len(), "{field:?}");
        }
    }

    #[test]
    fn rejects_bytes_that_are_not_an_fdt() {
        assert!(FitImage::new(b"not a FIT image").is_err());
        let mut bytes = repo_fit_image();
        bytes[0] ^= 0xff;
        assert!(FitImage::new(&bytes).is_err());
    }
}
