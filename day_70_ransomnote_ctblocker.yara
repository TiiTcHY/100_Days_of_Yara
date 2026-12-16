rule ransomnote_ctblocker
{
  meta:
    description = "Detects CTB-Locker ransomware ransom note (ctblocker.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ctblocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "CTB-Locker"

  strings:
    $a1 = "ohmva4gbywokzqso" nocase
    $b1 = "If you see the main locker window, follow the instructions on the locker" nocase
    $b2 = "Overwise, it's seems that you or your antivirus deleted the locker program" nocase
    $b3 = "public gates to the secret server" nocase

  condition:
    any of ($a*) or 2 of ($b*)
}
