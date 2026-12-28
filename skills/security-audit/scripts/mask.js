// Hides secret values in anything that is printed. Shared by scan.js and triage.js.
'use strict';
// tokens that a provider's own prefix gives away; plain groups only, because git searches the history with the same text
const PROVIDER = '(AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{50,}|glpat-[0-9A-Za-z_-]{20,}|(sk|rk)_live_[0-9A-Za-z]{20,}|xox[abprs]-[0-9A-Za-z-]{20,}|hooks[.]slack[.]com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{20,}|SG[.][0-9A-Za-z_-]{16,}[.][0-9A-Za-z_-]{32,}|npm_[0-9A-Za-z]{36}|(AccountKey|SharedAccessKey)=[0-9A-Za-z+/]{40,}=*';
const TOKEN = /(sk-(?:proj-|ant-)?|sk_live_|AKIA|AIza|gh[pousr]_|xox[bpas]-|eyJ)[A-Za-z0-9_\-.]{8,}/g;
function mask(s) {
  return s.replace(new RegExp(PROVIDER, 'g'), v => v.match(/^(hooks[.]slack[.]com\/services\/|[A-Za-z]+(_pat_|_live_|[-_.=])|.{4})/)[0] + '***').replace(TOKEN, '$1***')
    .replace(/((?:validation|decryption)Key\s*=\s*["'])[0-9A-Fa-f]{16,}/gi, '$1***')
    .replace(/((?:Password|Pwd)=)[^;"'\s]+/gi, '$1***').replace(/((?:Server|Data Source|User Id|Uid)\s*=.*?(?:Password|Pwd)\s*=\s*)[^;"']+/gi, '$1***')
    .replace(/(["']?[\w:]*(?:password|passwd|pwd|secret|apikey|api_key|passphrase|privatekey|signingkey|encryptionkey|accesstoken)\w*["']?\s*[:=]\s*[$@]*)(["'])(?!\s*\2)[^"']{3,}\2/gi, '$1$2***$2')
    .replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*/, '$1***');
}
const CONFIG = /\.(json|config|env|ya?ml|xml|properties)$|(^|\/)\.env/i;
function maskConfig(s) { return mask(s).replace(/("[\w:.]*(?:Key|Secret|Password|Token|PassPhrase|ConnectionString|Credential)\w*"\s*:\s*")[^"]*"/gi, '$1***"'); }
module.exports = { PROVIDER, mask, maskConfig, CONFIG };
