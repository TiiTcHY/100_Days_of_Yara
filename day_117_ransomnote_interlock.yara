rule ransomnote_interlock
{
  meta:
    description = "Detects Interlock ransomware ransom note (!!!OPEN_ME!!!.txt, FIRST_READ_ME.txt, README__.txt, READ_THIS_ONE_FIRST.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/interlock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Interlock"

  strings:
    $s1 = "ebhmkoohccl45qesdbvrjqtyro2hmhkmh6vkyfyjjzfllm3ix72aqaid" nocase
    $s2 = "INTERLOCK - CRITICAL SECURITY ALERT" nocase

  condition:
    1 of them
}
