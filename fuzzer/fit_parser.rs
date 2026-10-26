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

/// An image of a FIT whose data is not in the FIT (`mkimage -E -p`): it has `data-position` and `data-size`
/// instead of `data`. U-Boot reads it from (FIT address + `position`), see `fit_image_get_data()` in U-Boot's
/// `boot/image-fit.c` (the FIT spec calls `data-position` an absolute address, U-Boot does not)
#[derive(Debug, Clone, PartialEq)]
pub struct ExternalData {
    /// The image node name under `/images`, e.g. "kernel"
    pub image_name: String,
    pub position: usize,
    pub size: usize,
}

/// The images of the FIT that have external data, in `/images` order
pub fn external_data(bytes: &[u8]) -> Result<Vec<ExternalData>, FdtError> {
    let fdt = Fdt::new_unaligned(bytes)?;
    let Some(images) = fdt.find_node("/images") else {
        return Ok(Vec::new());
    };
    let be_u32 = |value: &[u8]| value.try_into().map(|cell: [u8; FDT_CELL_SIZE]| u32::from_be_bytes(cell) as usize).ok();

    let mut external = Vec::new();
    for image in images.children() {
        let (mut position, mut size) = (None, None);
        for prop in image.properties().iter() {
            match prop.name {
                "data-position" => position = be_u32(prop.value),
                "data-size" => size = be_u32(prop.value),
                _ => {}
            }
        }
        if let (Some(position), Some(size)) = (position, size) {
            external.push(ExternalData { image_name: image.name().to_string(), position, size });
        }
    }
    Ok(external)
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

    #[test]
    fn finds_the_external_images() {
        let bytes = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/external_image_files/fit.itb")).unwrap();
        let external = external_data(&bytes).unwrap();
        let names: Vec<&str> = external.iter().map(|e| e.image_name.as_str()).collect();
        assert_eq!(names, ["kernel", "fdt"]);
        assert_eq!(external[0].position, 0x1000000);
        // The fdt follows the kernel (mkimage -E aligns the data to 8 bytes)
        assert_eq!(external[1].position, (external[0].position + external[0].size).next_multiple_of(8));
    }

    #[test]
    fn a_fit_with_embedded_data_has_no_external_images() {
        assert!(external_data(&repo_fit_image()).unwrap().is_empty());
    }
}
