// Hides secret values in anything that is printed. Shared by scan.js and triage.js.
'use strict';
const TOKEN = /(sk-(?:proj-|ant-)?|sk_live_|AKIA|AIza|gh[pousr]_|xox[bpas]-|eyJ)[A-Za-z0-9_\-.]{8,}/g;
function mask(s) {
  return s.replace(TOKEN, '$1***')
    .replace(/((?:Password|Pwd)=)[^;"'\s]+/gi, '$1***').replace(/((?:Server|Data Source|User Id|Uid)\s*=.*?(?:Password|Pwd)\s*=\s*)[^;"']+/gi, '$1***')
    .replace(/(["']?[\w:]*(?:password|passwd|pwd|secret|apikey|api_key|passphrase|privatekey|signingkey|encryptionkey|accesstoken)\w*["']?\s*[:=]\s*[$@]*)(["'])(?!\s*\2)[^"']{3,}\2/gi, '$1$2***$2')
    .replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*/, '$1***');
}
const CONFIG = /\.(json|config|env|ya?ml|xml|properties)$|(^|\/)\.env/i;
function maskConfig(s) { return mask(s).replace(/("[\w:.]*(?:Key|Secret|Password|Token|PassPhrase|ConnectionString|Credential)\w*"\s*:\s*")[^"]*"/gi, '$1***"'); }
module.exports = { mask, maskConfig, CONFIG };
