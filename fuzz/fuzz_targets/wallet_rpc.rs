//! The JSON-RPC surface of `kd-wallet-rpc` (`module`): raw request strings, single or batch,
//! against an in-memory wallet with an offline node (request parsing, parameter decoding of
//! every method, address and payment-proof parsing). No panics.
#![no_main]

use std::sync::{Mutex, OnceLock};

use jsonrpsee::RpcModule;
use kd_fuzz::OfflineNode;
use kd_wallet::Wallet;
use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;

struct State {
    rt: Runtime,
    module: RpcModule<Mutex<Wallet>>,
}

fn state() -> &'static State {
    static S: OnceLock<State> = OnceLock::new();
    S.get_or_init(|| {
        let wallet = Wallet::restore(
            None,
            "",
            kd_fuzz::wallet_config(),
            Box::new(OfflineNode),
            &kd_fuzz::wallet_phrase(),
            "",
        )
        .expect("wallet");
        State {
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("runtime"),
            module: kd_wallet_rpc::module(wallet).expect("module"),
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let st = state();
    st.rt.block_on(async {
        let _ = st.module.raw_json_request(s, 1 << 20).await;
    });
});
