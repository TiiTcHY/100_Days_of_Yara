rule ransomnote_wastedlocker
{
  meta:
    description = "Detects WastedLocker ransomware ransom note (<victim>_info / wastedlocker.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/wastedlocker"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "WastedLocker"

  strings:
    $s1 = "YOUR NETWORK IS ENCRYPTED NOW" nocase
    $s2 = "TO GET THE PRICE FOR YOUR DATA" nocase
    $s3 = "DO NOT GIVE THIS EMAIL TO 3RD PARTIES" nocase
    $s4 = "[begin_key]" nocase
    $s5 = "[end_key]" nocase

  condition:
    3 of ($s*)
}
