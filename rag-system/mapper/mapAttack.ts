import { ATTACK_MAP } from "./attackMap";

export function mapAttack(prediction: string) {
  return ATTACK_MAP[prediction as keyof typeof ATTACK_MAP] || {
    attack_ids: [],
    tactic: "unknown",
    severity: "Low",
  };
}