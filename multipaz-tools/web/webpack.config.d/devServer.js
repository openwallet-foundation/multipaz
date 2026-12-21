if (config.devServer) {
    config.devServer.historyApiFallback = true;
    config.devServer.proxy = [
        {
            context: [
                '/api',
                '/s',
                '/verifier/reader-root',
                '/.well-known',
                '/issuer/challenge',
                '/issuer/par',
                '/issuer/token',
                '/issuer/nonce',
                '/issuer/credential',
                '/issuer/signing_certificate',
                '/issuer/iaca.pem',
                '/issuer/iaca.der',
                '/issuer/assets',
                '/issuer/.well-known',
                '/issuer/p',
                '/issuer/mpzpass',
            ],
            target: 'http://localhost:8012',
            changeOrigin: true,
        },
    ];
}
