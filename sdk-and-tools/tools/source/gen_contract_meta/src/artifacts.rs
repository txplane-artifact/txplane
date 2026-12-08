use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct ModuleArtifacts {
    pub package_name: String,
    pub out_dir: PathBuf,
    pub module_names: Vec<String>,
    pub layout_yaml: Option<PathBuf>,
}
