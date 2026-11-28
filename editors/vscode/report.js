'use strict';
const MAX_BYTES = 5 * 1024 * 1024;
const MAX_FINDINGS = 10000;
function clean(value, limit) {
  return value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, ' ').slice(0, limit);
}
function parseReport(input) {
  if (Buffer.byteLength(input, 'utf8') > MAX_BYTES) throw new Error('Report is too large');
  const data = JSON.parse(input);
  if (!data || data.schema_version !== 1 || !Number.isSafeInteger(data.workflows) ||
      data.workflows < 0 || typeof data.incomplete !== 'boolean' ||
      !Array.isArray(data.findings) || data.findings.length > MAX_FINDINGS) {
    throw new Error('Unsupported ActionReady report');
  }
  return {workflows: data.workflows, incomplete: data.incomplete,
    findings: data.findings.map(f => {
      if (!f || !['info', 'warning', 'error'].includes(f.level) ||
          !['rule','file','location','message','guidance'].every(k => typeof f[k] === 'string')) {
        throw new Error('Invalid finding');
      }
      return {level:f.level, rule:clean(f.rule,80), file:clean(f.file,600),
        location:clean(f.location,600), message:clean(f.message,1000), guidance:clean(f.guidance,2000)};
    })};
}
module.exports = {parseReport, MAX_BYTES};
