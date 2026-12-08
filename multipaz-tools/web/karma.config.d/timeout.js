// Increase Mocha test timeout for browser tests (Longfellow WASM proof generation and
// verification can exceed the default 2000ms Mocha timeout).
config.set({
    browserNoActivityTimeout: 120000,
    browserDisconnectTimeout: 60000,
    client: {
        mocha: {
            timeout: 120000
        }
    }
});
