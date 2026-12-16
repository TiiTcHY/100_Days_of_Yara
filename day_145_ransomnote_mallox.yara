rule ransomnote_mallox
{
  meta:
    description = "Detects Mallox ransomware ransom note (FILE RECOVERY.txt, HOW TO BACK FILES.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/mallox"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Mallox"

  strings:
    $s1 = "wtyafjyhwqrgo4a45wdvvwhen3cx4euie73qvlhkhvlrexljoyuklaad" nocase
    $s2 = "/mallox/privateSignin" nocase
    $s3 = /mallox(\.resurrection)?@onionmail\.org/ nocase
    $s4 = "Free test decryption allowed only for not valuable file with size less than 3MB" nocase
    $s5 = "Copy your private ID in the input field" nocase

  condition:
    any of ($s1, $s2, $s3) or ($s4 and $s5)
}
