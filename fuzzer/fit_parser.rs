use fdt::nodes::AsNode;
use fdt::{Fdt, FdtError};

/// Size of an FDT token (`FDT_BEGIN_NODE`, `FDT_PROP`, ...) and of the property `len` and `nameoff` fields
const FDT_CELL_SIZE: usize = 4;

/// The fields of a FIT image that the fuzzer can overwrite with its inputs, as (offset, length) pairs
pub struct FitImage {
    offsets: Vec<(usize, usize)>
}

impl FitImage {
    /// Parse the FIT image and keep the (offset from the start of the image, length) of these fields:
    /// - the name of every node, which follows its `FDT_BEGIN_NODE` token
    /// - the `len`, `nameoff` and value of every property, which follow its `FDT_PROP` token
    ///
    /// Empty fields (the root node name, properties without a value) are skipped.
    /// The fields are in image order
    pub fn new(bytes: &[u8]) -> Result<Self, FdtError> {
        let fdt = Fdt::new_unaligned(bytes)?;
        let root = fdt.root();
        let nodes = std::iter::once(root.as_node()).chain(root.all_nodes().map(|(_, node)| node));

        let mut offsets = Vec::new();
        for node in nodes {
            // FDT_BEGIN_NODE | name ("name@unit-address", NUL terminated)
            let name = node.name();
            let name_len = match (name.name, name.unit_address) {
                // The root node name is reported as "/", but it is empty in the image
                ("/", None) => 0,
                (name, None) => name.len(),
                (name, Some(unit_address)) => name.len() + 1 + unit_address.len(),
            };
            offsets.push((node.offset() + FDT_CELL_SIZE, name_len));

            // FDT_PROP | len | nameoff | value
            for prop in node.properties().iter() {
                offsets.push((prop.offset + FDT_CELL_SIZE, FDT_CELL_SIZE));
                offsets.push((prop.offset + 2 * FDT_CELL_SIZE, FDT_CELL_SIZE));
                offsets.push((prop.offset + 3 * FDT_CELL_SIZE, prop.value.len()));
            }
        }
        offsets.retain(|&(_, len)| len > 0);

        Ok(FitImage { offsets })
    }

    pub fn get_offs(&self) -> &[(usize, usize)] {
        &self.offsets
    }
}
