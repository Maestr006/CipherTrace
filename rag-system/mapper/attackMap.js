const ATTACK_MAP = {

  brute_force: {
    attack_ids: ["T1110", "T1078"],
    tactic: "credential-access",
    severity: "Medium",
  },

  ddos: {
    attack_ids: ["T1498"],
    tactic: "impact",
    severity: "Critical",
  },

  malware: {
    attack_ids: ["T1204", "T1059"],
    tactic: "execution",
    severity: "High",
  },

  data_exfiltration: {
    attack_ids: ["T1041", "T1020"],
    tactic: "exfiltration",
    severity: "Critical",
  },

  phishing: {
    attack_ids: ["T1566"],
    tactic: "initial-access",
    severity: "High",
  },

  insider_threat: {
    attack_ids: ["T1530", "T1651"],
    tactic: "collection",
    severity: "Critical",
  },

  reconnaissance: {
    attack_ids: ["T1595", "T1590"],
    tactic: "reconnaissance",
    severity: "Medium",
  },

  low_and_slow: {
    attack_ids: ["T1029", "T1562"],
    tactic: "defense-evasion",
    severity: "High",
  },

};

module.exports = { ATTACK_MAP };