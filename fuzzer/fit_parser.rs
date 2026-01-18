use fdt_parser::{Fdt, FdtError};

pub struct FitImage {
    node_offs: Vec<usize>
}

impl FitImage {
    pub fn new(bytes: Vec<u8>) -> Result<Self, FdtError> {
        let  fdt = match Fdt::from_bytes(&bytes) {
        Ok(_fdt) => {
            _fdt
        },
        Err(e) => {
            return Err(e)
        }
        };
        let mut off_vec = Vec::<usize>::new();
        off_vec.push(0);

        for node in fdt.all_nodes() {
            off_vec.push(node.meta.pos);
        }

        Ok(FitImage { node_offs: off_vec })
    }

    pub fn get_offs(&self) -> Vec<usize> {
        self.node_offs.clone()
    }
}