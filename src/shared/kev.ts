export const kevSource = 'https://github.com/cisagov/kev-data';
export const kevIntervalMs = 120_000;

export interface KevEntry {
  id: string;
  title: string;
  vendor: string;
  product: string;
  added: string;
  remediation: string;
}

export interface KevSnapshot {
  status: 'loading' | 'checking' | 'current' | 'unavailable';
  version?: string;
  checkedAt?: string;
  nextCheckAt?: string;
  total: number;
  entries: KevEntry[];
  history: { at: string; message: string }[];
}
