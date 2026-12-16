rule ransomnote_reynolds
{
  meta:
    description = "Detects Reynolds ransomware ransom note (___RestoreYourFiles___.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/reynolds"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Reynolds"

  strings:
    $s1 = "All your important files have been encrypted!" nocase
    $s2 = "Our poison ID:" nocase
    $s3 = "6F7831EBB5EEB933275BD6F4B4AA888918E9B7E40454A477CADDE7EE02461153D3B77AE50798" nocase
    $s4 = "bs2tlg32pfjwmclm22cyngqmoo24cdlhfxzbruwrdaxumisfeory32qd.onion" nocase
    $s5 = "session download address: https://qtox.github.io" nocase

  condition:
    3 of them
}
