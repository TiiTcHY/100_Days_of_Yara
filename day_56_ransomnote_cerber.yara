rule ransomnote_cerber
{
  meta:
    description = "Detects Cerber ransomware ransom note (_READ_THIS_FILE_*.txt, cerber.txt, crbr.txt, read-me3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cerber"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Cerber"

  strings:
    $a1 = "CERBER RANSOMWARE" nocase
    $a2 = "You have turned to be a part of a big community #CerberRansomware" nocase
    $a3 = "Cannot you find the files you need?" nocase
    $b1 = "Hi, I'am CRBR ENCRYPTOR" nocase
    $b2 = "(*_R_E_A_D___T_H_I_S_*)" nocase
    $c1 = "C3RB3R INSTRUCTIONS" nocase
    $c2 = "C3rb3r Decryptor" nocase
    $d1 = "(*_READ_THIS_FILE_*)" nocase
    $d2 = "These are temporary addresses! They will be available for a limited amount of time" nocase

  condition:
    any of ($a*) or any of ($b*) or any of ($c*) or all of ($d*)
}
