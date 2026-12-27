// Wake-device staff actuator, retaining the registered wake-on-LAN wire behavior.
use serde_json::Value;

pub fn command_json(metadata: Value) -> Result<Value, String> {
    crate::routes::gate_receipts::wake_stop_json(metadata).map_err(String::from)
}

pub fn command(metadata: Value) -> i32 {
    match command_json(metadata) {
        Ok(value) => {
            let output = match serde_json::to_string_pretty(&value) {
                Ok(output) => output,
                Err(_) => {
                    eprintln!("caduceus-network-wake-receipt-serialization-failed");
                    return 1;
                }
            };
            println!("{output}");
            0
        }
        Err(error) => {
            eprintln!("{error}");
            1
        }
    }
}

pub fn register(router: axum::Router) -> axum::Router {
    router
}
