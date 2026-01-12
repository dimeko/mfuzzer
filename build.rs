// build.rs

// use std::{
//     env,
//     io::{stdout, Write},
//     path::{Path, PathBuf},
//     process::exit,
// };

// use which::which;

use libafl_qemu_build::build_libafl_qemu;

// fn build_dep_check(tools: &[&str]) {
//     for tool in tools {
//         println!("Checking for build tool {tool}...");

//         if let Ok(path) = which(tool) {
//             println!("Found build tool {}", path.to_str().unwrap());
//         } else {
//             println!("ERROR: missing build tool {tool}");
//             exit(1);
//         };
//     }
// }


fn main() {
    build_libafl_qemu();

    // let out_path = PathBuf::from(&env::var_os("OUT_DIR").unwrap());

    // println!("OUT_PATH: {:?}", out_path);

    // // build_dep_check(&["clang", "clang++"]);

    // let symcc_dir = clone_and_build_symcc(&out_path);

    // let runtime_dir = std::env::current_dir().unwrap().join("../concolic_runtime");
    //  // Build the runtime
    // std::process::Command::new("cargo")
    //     .current_dir(&runtime_dir)
    //     .env_remove("CARGO_TARGET_DIR")
    //     .arg("build")
    //     .arg("--release")
    //     .status()
    //     .expect("Failed to build runtime");

    // std::fs::copy(
    //     runtime_dir
    //         .join("target")
    //         .join("release")
    //         .join("libSymRuntime.so"),
    //     runtime_dir.join("libSymRuntime.so"),
    // )
    // .unwrap();

    // if !runtime_dir.join("libSymRuntime.so").exists() {
    //     println!("cargo:warning=Runtime not found. Build it first.");
    //     exit(1);
    // }

    // unsafe {
    //     std::env::set_var("CC", symcc_dir.join("symcc"));
    //     std::env::set_var("CXX", symcc_dir.join("sym++"));
    //     std::env::set_var("SYMCC_RUNTIME_DIR", runtime_dir);
    // }

    // println!("cargo:rerun-if-changed=harness_symcc.c");

    // std::process::Command::new("cargo")
    //     .arg("make")
    //     .arg("build_uboot")
    //     .status()
    //     .expect("Failed to build u-boot");
}


// fn clone_and_build_symcc(out_path: &Path) -> PathBuf {
//     let repo_dir = out_path.join("libafl_symcc_src");
//     if !repo_dir.exists() {
//         symcc_libafl::clone_symcc(&repo_dir);
//     }

//     symcc_libafl::build_symcc(&repo_dir)
// }

// if(argv[0][0] == '!') {
// 						if(argv[0][1] == '@') {
// 							if(argv[0][2] == '3') {
// 								if(argv[0][3] == '(') {
// 									char* f = malloc(sizeof(char)*3);
// 									f[0] = '1';
// 									f[1] = '1';
// 									f[2] = '1';
// 									f[3] = '1';
// 									f[4] = '1';
// 									bootbreakpoint();
// 								}
// 							}
// 						}	
// 					}