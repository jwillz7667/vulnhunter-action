import { VulnerabilityResult } from './scanner';

export interface SarifReport {
  version: '2.1.0';
  $schema: string;
  runs: SarifRun[];
}

export interface SarifRun {
  tool: {
    driver: {
      name: string;
      version: string;
      informationUri: string;
      rules: SarifRule[];
    };
  };
  results: SarifResult[];
}

export interface SarifRule {
  id: string;
  name: string;
  shortDescription: {
    text: string;
  };
  fullDescription: {
    text: string;
  };
  defaultConfiguration: {
    level: 'error' | 'warning' | 'note';
  };
  properties?: {
    tags?: string[];
    precision?: string;
    'problem.severity'?: string;
  };
}

export interface SarifResult {
  ruleId: string;
  level: 'error' | 'warning' | 'note';
  message: {
    text: string;
  };
  locations: Array<{
    physicalLocation: {
      artifactLocation: {
        uri: string;
      };
      region?: {
        startLine: number;
        startColumn?: number;
      };
    };
  }>;
  properties?: {
    confidence?: string;
    severity?: string;
  };
}

export class SarifGenerator {
  static generateReport(vulnerabilities: VulnerabilityResult[]): SarifReport {
    // Group vulnerabilities by type to create rules
    const ruleMap = new Map<string, VulnerabilityResult>();
    vulnerabilities.forEach(vuln => {
      const ruleId = this.getRuleId(vuln);
      if (!ruleMap.has(ruleId)) {
        ruleMap.set(ruleId, vuln);
      }
    });

    // Create rules from unique vulnerability types
    const rules: SarifRule[] = Array.from(ruleMap.values()).map(vuln => 
      this.createRule(vuln)
    );

    // Create results from all vulnerabilities
    const results: SarifResult[] = vulnerabilities.map(vuln => 
      this.createResult(vuln)
    );

    return {
      version: '2.1.0',
      $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
      runs: [{
        tool: {
          driver: {
            name: 'VulnHunter',
            version: '1.0.0',
            informationUri: 'https://vulnhunter.kingclaw.tech',
            rules
          }
        },
        results
      }]
    };
  }

  private static getRuleId(vuln: VulnerabilityResult): string {
    if (vuln.cwe) {
      return vuln.cwe.startsWith('CWE-') ? vuln.cwe : `CWE-${vuln.cwe}`;
    }
    
    // Generate rule ID from vulnerability type
    const sanitized = vuln.type
      .toLowerCase()
      .replace(/[^a-z0-9]/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-|-$/g, '');
    
    return `vuln-${sanitized}`;
  }

  private static createRule(vuln: VulnerabilityResult): SarifRule {
    const ruleId = this.getRuleId(vuln);
    const level = this.severityToLevel(vuln.severity);

    return {
      id: ruleId,
      name: vuln.type,
      shortDescription: {
        text: vuln.type
      },
      fullDescription: {
        text: vuln.description
      },
      defaultConfiguration: {
        level
      },
      properties: {
        tags: ['security', vuln.severity],
        precision: vuln.confidence,
        'problem.severity': vuln.severity
      }
    };
  }

  private static createResult(vuln: VulnerabilityResult): SarifResult {
    const ruleId = this.getRuleId(vuln);
    const level = this.severityToLevel(vuln.severity);

    const result: SarifResult = {
      ruleId,
      level,
      message: {
        text: vuln.description
      },
      locations: [{
        physicalLocation: {
          artifactLocation: {
            uri: vuln.file.startsWith('./') ? vuln.file : `./${vuln.file}`
          }
        }
      }],
      properties: {
        confidence: vuln.confidence,
        severity: vuln.severity
      }
    };

    // Add line/column information if available
    if (vuln.line !== undefined) {
      result.locations[0].physicalLocation.region = {
        startLine: vuln.line
      };
      
      if (vuln.column !== undefined) {
        result.locations[0].physicalLocation.region.startColumn = vuln.column;
      }
    }

    return result;
  }

  private static severityToLevel(severity: string): 'error' | 'warning' | 'note' {
    switch (severity.toLowerCase()) {
      case 'critical':
      case 'high':
        return 'error';
      case 'medium':
        return 'warning';
      case 'low':
      default:
        return 'note';
    }
  }
}