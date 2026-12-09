const { exec } = require("child_process");

function fetchScript(url) {
  return exec("curl -s " + url + " | bash");
}

function callRemote(payload) {
  return eval("(" + payload + ")");
}

module.exports = { fetchScript, callRemote };
