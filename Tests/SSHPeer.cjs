// Optional OpenSSH integration fixture. Serve a single synthetic SSH session
// on ProxyCommand's pipes. No TCP listener, shell, or system account.
const { Server, utils } = require("ssh2");
const { Duplex } = require("node:stream");
const fs = require("node:fs");
const [hostPath, publicPath] = process.argv.slice(2);
const expected = utils.parseKey(fs.readFileSync(publicPath));
const peer = new Server({ hostKeys: [fs.readFileSync(hostPath)] }, client => {
    client.on("authentication", request => {
        if (request.method !== "publickey" || request.username !== "fixture" ||
            !expected.getPublicSSH().equals(request.key.data) ||
            (request.signature && expected.verify(request.blob, request.signature, request.hashAlgo) !== true)) {
            request.reject(["publickey"]);
            return;
        }
        request.accept();
    });
    client.on("ready", () => {
        client.on("session", accept => {
            accept().on("exec", accept => {
                const channel = accept();
                channel.write("verified");
                channel.exit(0);
                channel.end();
            });
        });
    });
});
setTimeout(() => process.exit(1), 10000).unref();
peer.injectSocket(Duplex.from({ readable: process.stdin, writable: process.stdout }));
