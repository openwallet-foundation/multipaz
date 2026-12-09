// Increase Mocha and Karma socket timeouts for browser tests (synchronous Longfellow WASM
// proof generation and verification can exceed the default 2000ms Mocha timeout and 5000ms
// Karma socket.io pingTimeout, which otherwise causes transient disconnects that silently
// drop test results).
config.set({
    browserNoActivityTimeout: 120000,
    browserDisconnectTimeout: 60000,
    browserSocketTimeout: 60000,
    pingTimeout: 60000,
    client: {
        mocha: {
            timeout: 120000
        }
    }
});
