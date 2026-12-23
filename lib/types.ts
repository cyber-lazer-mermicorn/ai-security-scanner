export type RiskLevel = 'none' | 'low' | 'medium' | 'high' | 'critical';

export interface ScanFinding {
  type: string;
  count: number;
  severity: RiskLevel;
  detail?: string;
}

export interface ScanResult {
  safe: boolean;
  riskScore: number;
  findings: ScanFinding[];
  scannedAt: string;
}
