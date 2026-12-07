if (config.devServer) {
    config.devServer.historyApiFallback = true;
    config.devServer.proxy = [
        {
            context: ['/api', '/s', '/verifier/reader-root'],
            target: 'http://localhost:8012',
            changeOrigin: true,
        },
    ];
}
