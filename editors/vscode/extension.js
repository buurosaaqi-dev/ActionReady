'use strict';
const vscode = require('vscode');
const {parseReport, MAX_BYTES} = require('./report');

function activate(context) {
  const output = vscode.window.createOutputChannel('ActionReady');
  context.subscriptions.push(output);
  context.subscriptions.push(vscode.commands.registerCommand('actionready.openReport', async () => {
    try {
      const selected = await vscode.window.showOpenDialog({
        canSelectMany:false, canSelectFiles:true, canSelectFolders:false,
        filters:{'ActionReady JSON':['json']}, openLabel:'Open readiness report'
      });
      if (!selected || !selected.length) return;
      const uri = selected[0];
      if (uri.scheme !== 'file') throw new Error('Only local files are supported');
      const stat = await vscode.workspace.fs.stat(uri);
      if (stat.size > MAX_BYTES) throw new Error('Report is too large');
      const data = parseReport(Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8'));
      output.clear();
      output.appendLine('ActionReady: ' + data.workflows + ' workflows; ' + data.findings.length + ' findings');
      output.appendLine(data.incomplete ? 'Incomplete scan; manual review required.' :
        'Static checks only; a missing finding is not proof of safety.');
      for (const f of data.findings) {
        output.appendLine('[' + f.level.toUpperCase() + '] ' + f.rule + ' ' + f.file + ' ' + f.location);
        output.appendLine(f.message + '\nNext: ' + f.guidance);
      }
      output.show(true);
      if (data.findings.length) {
        const pick = await vscode.window.showQuickPick(data.findings.map(f => ({
          label: f.rule + ' — ' + f.level, description:f.file, detail:f.message, finding:f
        })), {placeHolder:'Choose a finding for remediation guidance'});
        if (pick) vscode.window.showInformationMessage(pick.finding.guidance);
      }
    } catch (e) {
      vscode.window.showErrorMessage('Could not open ActionReady report. Check the JSON format and file size.');
    }
  }));
}
module.exports = {activate, deactivate(){}};
