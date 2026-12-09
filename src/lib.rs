//! Hongguo short drama plugin for Iris Media Player (protocol v2 / ABI v2).

pub mod api;
pub mod crypto;
pub mod mp4;
pub mod presets;
pub mod source;
pub mod state;
pub mod stream;
pub mod ui;

use iris_plugin_sdk::{
    api::v2::{ErrorCode, HostCommand, HostEvent},
    client::Host,
    serde_json::Value,
};

#[derive(Default)]
pub struct HongguoPlugin;

impl HongguoPlugin {
    pub fn on_event(
        &mut self,
        _event: HostEvent<Value>,
        _host: &mut impl Host,
    ) -> Result<Vec<HostCommand>, ErrorCode> {
        Ok(Vec::new())
    }
}

iris_plugin_sdk::export_typed_plugin!(HongguoPlugin, |plugin, event| {
    plugin.on_event(event, &mut iris_plugin_sdk::client::WasmHost)
});
