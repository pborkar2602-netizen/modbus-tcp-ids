/**
 * Modbus IDS - TypeScript API Contract Types
 * Corresponds to backend/schemas/contracts.py
 *
 * Source Citations:
 * - Modbus_Project_Synopsis_Set2_Jamila_Papers.docx
 * - Prajwal_STC_Seminar_Report_Modbus.docx
 */

export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';

export type AlertStatus =
  | 'open'
  | 'isolated'
  | 'acknowledged'
  | 'investigating'
  | 'mitigated'
  | 'closed';

export type AttackType =
  | 'device_spoofing'
  | 'register_probing'
  | 'replay_attack'
  | 'function_code_misuse'
  | 'unauthorized_write_burst'
  | 'false_data_injection'
  | 'tcp_exhaustion'
  | 'dos_flooding'
  | 'mitm'
  | 'reconnaissance'
  | 'length_manipulation'
  | 'unclassified_anomaly';

export type ModbusMemoryFamily =
  | 'coils'
  | 'discrete_inputs'
  | 'input_registers'
  | 'holding_registers';

export interface ModbusPacket {
  timestamp: number;
  src_ip: string;
  dst_ip: string;
  src_port: number;
  dst_port: number;
  transaction_id: number;
  unit_id: number;
  function_code: number;
  is_request: boolean;
  is_exception: boolean;
  payload_len: number;
  start_address?: number | null;
  quantity?: number | null;
  is_mock?: boolean;
  is_retransmission?: boolean;
  mbap_length?: number | null;
  length_inconsistent?: boolean;
  decoded_values?: (number | boolean)[] | null;
  adus_per_segment?: number;
  byte_count_inconsistent?: boolean;
}

export interface DeviceProfile {
  device_ip: string;
  unit_id: number;
  is_master?: boolean;
  allowed_function_codes: number[];
  function_code_distribution?: Record<string, number>;
  known_masters?: string[];
  address_ranges?: Partial<Record<'coils' | 'discrete_inputs' | 'input_registers' | 'holding_registers', [number, number]>>;
  allowed_read_address_min?: number | null;
  allowed_read_address_max?: number | null;
  allowed_write_address_min?: number | null;
  allowed_write_address_max?: number | null;
  mean_polling_interval_ms?: number;
  std_polling_interval_ms?: number;
  max_requests_per_second?: number;
  total_samples_observed?: number;
  last_seen_timestamp?: number;
  is_calibrated?: boolean;
  is_mock?: boolean;
}

export interface Alert {
  id: string;
  timestamp: number;
  severity: AlertSeverity;
  confidence: number;
  risk_score: number;
  engines_triggered: string[];
  src_ip: string;
  dst_ip: string;
  unit_id: number;
  function_code: number;
  attack_type: AttackType;
  explanation: string;
  evidence: string[];
  recommended_action?: string | null;
  engine_scores?: Record<string, number> | null;
  status: AlertStatus;
  is_mock?: boolean;
}

export interface MitigationCommand {
  src_ip: string;
  alert_id?: string | null;
  reason?: string | null;
}

export interface MitigationResponse {
  success: boolean;
  isolated_ip?: string;
  released_ip?: string;
  mechanism?: string;
  timestamp?: number;
  is_mock?: boolean;
}

export interface StreamMessage<T = unknown> {
  type: 'packet' | 'alert' | 'stats' | 'isolation';
  timestamp: number;
  payload: T;
  is_mock?: boolean;
}

export type StreamMessageEnvelope<T = unknown> = StreamMessage<T>;
