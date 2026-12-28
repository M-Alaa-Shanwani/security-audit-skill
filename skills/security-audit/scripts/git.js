// Options for every git call on the audited project. A copied repository can name programs in its own .git/config that git
// starts while it only reads (a file-system monitor, hooks); an audit must not run them.
'use strict';
const SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=' + require('os').devNull];
module.exports = { SAFE };
