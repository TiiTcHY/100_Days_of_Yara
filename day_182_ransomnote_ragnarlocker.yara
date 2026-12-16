rule ransomnote_ragnarlocker
{
  meta:
    description = "Detects Ragnar Locker ransomware ransom note (!_^_README_NOTES_RAGNAR_^_!.txt, ragnarlocker1.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ragnarlocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Ragnar Locker"

  strings:
    $s1 = "R  A  G  N  A  R    L  O  C  K  E  R" nocase
    $s2 = "YOU HAVE TO CONTACT US via LIVE CHAT IMMEDIATELY TO RESOLVE THIS CASE AND MAKE A DEAL" nocase
    $s3 = "---A PRIVATE KEY---" nocase
    $s4 = "ragnarjtm25k3w4cy6kvfttfhm24mpynikjt7yll5pvpfo4a7yuzweyd.onion" nocase
    $s5 = "rgleaktxuey67yrgspmhvtnrqtgogur35lwdrup4d3igtbm3pupc4lyd.onion" nocase
    $s6 = "WHAT SHOULD YOU DO]" nocase

  condition:
    3 of them
}
