import * as core from '@actions/core';
import * as github from '@actions/github';
import * as glob from '@actions/glob';
import { writeFileSync } from 'fs';
import { VulnHunterScanner, VulnerabilityResult } from './scanner';
import { SarifGenerator } from './sarif';

interface ScanStats {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  filesScanned: number;
  errors: string[];
}

async function main(): Promise<void> {
  try {
    // Get inputs
    const apiKey = core.getInput('api-key', { required: true });
    const scanPath = core.getInput('path') || '.';
    const failOn = core.getInput('fail-on') || 'high';
    const format = core.getInput('format') || 'table';
    const languagesInput = core.getInput('languages') || 'auto';
    const maxFileSize = parseInt(core.getInput('max-file-size') || '50000');

    // Parse languages
    const languages = languagesInput === 'auto' 
      ? ['auto'] 
      : languagesInput.split(',').map(lang => lang.trim().toLowerCase());

    core.info(`Starting VulnHunter scan...`);
    core.info(`Scan path: ${scanPath}`);
    core.info(`Languages: ${languages.join(', ')}`);
    core.info(`Format: ${format}`);
    core.info(`Fail on: ${failOn}`);

    // Find files to scan
    const globber = await glob.create(
      `${scanPath}/**/*.{js,jsx,ts,tsx,py,sol,go,rs,java,c,cpp,cc,cxx,h,hpp,php,rb,cs,swift,kt,scala}`,
      {
        followSymbolicLinks: false
      }
    );
    
    const allFiles = await globber.glob();
    
    // Filter by language if specified
    const filesToScan = allFiles.filter(file => 
      VulnHunterScanner.shouldScanFile(file, languages)
    );

    if (filesToScan.length === 0) {
      core.warning('No files found to scan');
      setOutputs({ total: 0, critical: 0, high: 0, medium: 0, low: 0, filesScanned: 0, errors: [] });
      return;
    }

    core.info(`Found ${filesToScan.length} files to scan`);

    // Initialize scanner
    const scanner = new VulnHunterScanner(apiKey);
    
    // Scan all files
    const allVulnerabilities: VulnerabilityResult[] = [];
    const stats: ScanStats = {
      total: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      filesScanned: 0,
      errors: []
    };

    for (const filePath of filesToScan) {
      core.info(`Scanning: ${filePath}`);
      
      try {
        const result = await scanner.scanFile(filePath, maxFileSize);
        stats.filesScanned++;
        
        if (!result.success && result.error) {
          stats.errors.push(`${filePath}: ${result.error}`);
          core.warning(`Scan failed for ${filePath}: ${result.error}`);
          continue;
        }

        // Add vulnerabilities
        allVulnerabilities.push(...result.vulnerabilities);
        
        // Update stats
        result.vulnerabilities.forEach(vuln => {
          stats.total++;
          switch (vuln.severity) {
            case 'critical': stats.critical++; break;
            case 'high': stats.high++; break;
            case 'medium': stats.medium++; break;
            case 'low': stats.low++; break;
          }
        });

        if (result.vulnerabilities.length > 0) {
          core.info(`Found ${result.vulnerabilities.length} vulnerabilities in ${filePath}`);
        }
        
      } catch (error) {
        const errorMsg = error instanceof Error ? error.message : 'Unknown error';
        stats.errors.push(`${filePath}: ${errorMsg}`);
        core.error(`Failed to scan ${filePath}: ${errorMsg}`);
      }
    }

    // Generate output based on format
    let resultsPath = '';
    
    if (format === 'sarif') {
      resultsPath = 'vulnhunter-results.sarif';
      const sarifReport = SarifGenerator.generateReport(allVulnerabilities);
      writeFileSync(resultsPath, JSON.stringify(sarifReport, null, 2));
      core.info(`SARIF report written to ${resultsPath}`);
    } else if (format === 'json') {
      resultsPath = 'vulnhunter-results.json';
      writeFileSync(resultsPath, JSON.stringify({
        stats,
        vulnerabilities: allVulnerabilities
      }, null, 2));
      core.info(`JSON report written to ${resultsPath}`);
    }

    // Generate summary
    await generateSummary(stats, allVulnerabilities, format);

    // Set outputs
    setOutputs(stats, resultsPath);

    // Add annotations for vulnerabilities
    await addAnnotations(allVulnerabilities);

    // Check if we should fail the action
    const shouldFail = shouldFailAction(stats, failOn);
    
    if (shouldFail) {
      const failMessage = `VulnHunter scan failed: Found vulnerabilities that meet or exceed '${failOn}' severity threshold`;
      core.setFailed(failMessage);
    } else {
      core.info('VulnHunter scan completed successfully');
    }

  } catch (error) {
    const errorMessage = error instanceof Error ? error.message : 'Unknown error occurred';
    core.setFailed(`VulnHunter action failed: ${errorMessage}`);
  }
}

function setOutputs(stats: ScanStats, resultsPath: string = ''): void {
  core.setOutput('total', stats.total.toString());
  core.setOutput('critical', stats.critical.toString());
  core.setOutput('high', stats.high.toString());
  core.setOutput('medium', stats.medium.toString());
  core.setOutput('low', stats.low.toString());
  core.setOutput('results-path', resultsPath);
}

async function generateSummary(stats: ScanStats, vulnerabilities: VulnerabilityResult[], format: string): Promise<void> {
  const summary = core.summary;
  
  summary.addHeading('🛡️ VulnHunter Security Scan Results', 1);
  
  // Stats table
  summary.addTable([
    [{data: 'Severity', header: true}, {data: 'Count', header: true}],
    [{data: 'Critical', header: false}, {data: stats.critical.toString(), header: false}],
    [{data: 'High', header: false}, {data: stats.high.toString(), header: false}],
    [{data: 'Medium', header: false}, {data: stats.medium.toString(), header: false}],
    [{data: 'Low', header: false}, {data: stats.low.toString(), header: false}],
    [{data: '**Total**', header: false}, {data: `**${stats.total}**`, header: false}]
  ]);

  summary.addRaw(`\n📊 **Files Scanned:** ${stats.filesScanned}\n`);

  // Errors if any
  if (stats.errors.length > 0) {
    summary.addHeading('❌ Scan Errors', 3);
    stats.errors.forEach(error => {
      summary.addRaw(`- ${error}\n`);
    });
  }

  // Top vulnerabilities
  if (vulnerabilities.length > 0) {
    summary.addHeading('🔍 Found Vulnerabilities', 3);
    
    const topVulns = vulnerabilities.slice(0, 10); // Show top 10
    const vulnTable = [
      [{data: 'File', header: true}, {data: 'Type', header: true}, {data: 'Severity', header: true}, {data: 'Description', header: true}]
    ];
    
    topVulns.forEach(vuln => {
      vulnTable.push([
        {data: vuln.file, header: false},
        {data: vuln.type, header: false},
        {data: `${getSeverityEmoji(vuln.severity)} ${vuln.severity}`, header: false},
        {data: vuln.description.substring(0, 100) + (vuln.description.length > 100 ? '...' : ''), header: false}
      ]);
    });
    
    summary.addTable(vulnTable);
    
    if (vulnerabilities.length > 10) {
      summary.addRaw(`\n_... and ${vulnerabilities.length - 10} more vulnerabilities_\n`);
    }
  } else {
    summary.addRaw('\n✅ **No vulnerabilities found!**\n');
  }

  await summary.write();
}

async function addAnnotations(vulnerabilities: VulnerabilityResult[]): Promise<void> {
  // Add annotations for critical and high severity issues
  const importantVulns = vulnerabilities.filter(v => 
    v.severity === 'critical' || v.severity === 'high'
  );

  for (const vuln of importantVulns.slice(0, 10)) { // Limit to 10 annotations
    const annotationLevel = vuln.severity === 'critical' ? 'error' : 'warning';
    
    const properties: any = {
      title: `${vuln.severity.toUpperCase()}: ${vuln.type}`,
      file: vuln.file
    };

    if (vuln.line) {
      properties.startLine = vuln.line;
      properties.endLine = vuln.line;
    }

    if (vuln.column) {
      properties.startColumn = vuln.column;
      properties.endColumn = vuln.column;
    }

    if (annotationLevel === 'error') {
      core.error(vuln.description, properties);
    } else {
      core.warning(vuln.description, properties);
    }
  }
}

function shouldFailAction(stats: ScanStats, failOn: string): boolean {
  if (failOn === 'never') return false;
  
  const severityLevels = ['low', 'medium', 'high', 'critical'];
  const failThreshold = severityLevels.indexOf(failOn.toLowerCase());
  
  if (failThreshold === -1) {
    core.warning(`Invalid fail-on value: ${failOn}. Using 'high' as default.`);
    return stats.critical > 0 || stats.high > 0;
  }
  
  // Check if we have vulnerabilities at or above the threshold
  if (failThreshold <= 0 && stats.low > 0) return true;
  if (failThreshold <= 1 && stats.medium > 0) return true;
  if (failThreshold <= 2 && stats.high > 0) return true;
  if (failThreshold <= 3 && stats.critical > 0) return true;
  
  return false;
}

function getSeverityEmoji(severity: string): string {
  switch (severity.toLowerCase()) {
    case 'critical': return '🚨';
    case 'high': return '🔴';
    case 'medium': return '🟡';
    case 'low': return '🟢';
    default: return '⚪';
  }
}

// Run the action
if (require.main === module) {
  main();
}