import { readFileSync } from 'fs';

export interface VulnerabilityResult {
  severity: 'critical' | 'high' | 'medium' | 'low';
  type: string;
  description: string;
  line?: number;
  column?: number;
  file: string;
  cwe?: string;
  confidence: 'high' | 'medium' | 'low';
}

export interface ScanResponse {
  success: boolean;
  vulnerabilities: VulnerabilityResult[];
  error?: string;
}

export class VulnHunterScanner {
  private apiKey: string;
  private primaryEndpoint = 'http://134.199.142.165:8300/api/scan';
  private fallbackEndpoint = 'https://vulnhunter.kingclaw.tech/api/scan';

  constructor(apiKey: string) {
    this.apiKey = apiKey;
  }

  async scanFile(filePath: string, maxFileSize: number = 50000): Promise<ScanResponse> {
    try {
      // Read file content
      const content = readFileSync(filePath, 'utf8');
      
      // Check file size
      if (content.length > maxFileSize) {
        return {
          success: false,
          vulnerabilities: [],
          error: `File ${filePath} exceeds maximum size of ${maxFileSize} bytes`
        };
      }

      // Try primary endpoint first
      try {
        return await this.callApi(this.primaryEndpoint, content, filePath);
      } catch (primaryError) {
        console.warn(`Primary endpoint failed for ${filePath}, trying fallback...`);
        // Try fallback endpoint
        return await this.callApi(this.fallbackEndpoint, content, filePath);
      }
    } catch (error) {
      return {
        success: false,
        vulnerabilities: [],
        error: `Failed to scan ${filePath}: ${error instanceof Error ? error.message : 'Unknown error'}`
      };
    }
  }

  private async callApi(endpoint: string, content: string, filePath: string): Promise<ScanResponse> {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': this.apiKey,
        'User-Agent': 'VulnHunter-GitHub-Action/1.0.0'
      },
      body: JSON.stringify({
        code: content,
        filename: filePath
      })
    });

    if (!response.ok) {
      throw new Error(`API request failed: ${response.status} ${response.statusText}`);
    }

    const result: any = await response.json();
    
    // Transform API response to our format if needed
    const vulnerabilities: VulnerabilityResult[] = Array.isArray(result?.vulnerabilities) 
      ? result.vulnerabilities.map((vuln: any) => ({
          ...vuln,
          file: filePath,
          severity: vuln.severity || 'medium',
          confidence: vuln.confidence || 'medium'
        }))
      : [];

    return {
      success: result?.success !== false,
      vulnerabilities,
      error: result?.error
    };
  }

  static getLanguageFromExtension(filePath: string): string | null {
    const ext = filePath.split('.').pop()?.toLowerCase();
    const extensionMap: Record<string, string> = {
      'js': 'javascript',
      'jsx': 'javascript',
      'ts': 'typescript',
      'tsx': 'typescript',
      'py': 'python',
      'sol': 'solidity',
      'go': 'go',
      'rs': 'rust',
      'java': 'java',
      'c': 'c',
      'cpp': 'cpp',
      'cc': 'cpp',
      'cxx': 'cpp',
      'h': 'c',
      'hpp': 'cpp',
      'php': 'php',
      'rb': 'ruby',
      'cs': 'csharp',
      'swift': 'swift',
      'kt': 'kotlin',
      'scala': 'scala'
    };
    return ext ? extensionMap[ext] || null : null;
  }

  static shouldScanFile(filePath: string, allowedLanguages: string[]): boolean {
    if (allowedLanguages.includes('auto')) {
      return VulnHunterScanner.getLanguageFromExtension(filePath) !== null;
    }
    
    const language = VulnHunterScanner.getLanguageFromExtension(filePath);
    return language ? allowedLanguages.includes(language) : false;
  }
}