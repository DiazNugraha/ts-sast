type severityType = "HIGH" | "MEDIUM" | "LOW";

interface IVulnerability {
  file: string;
  ruleId: string;
  cwe: string;
  message: string;
  line: number;
  severity: severityType;
}
