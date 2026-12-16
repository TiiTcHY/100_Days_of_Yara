rule ransomnote_bluewindgroup
{
  meta:
    description = "Detects Blue Wind Group ransomware ransom note ([rand].README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bluewindgroup"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Blue Wind Group"

  strings:
    $s1 = "We have viewed your email data in MailStore" nocase
    $s2 = "Life is too short to be sad. Be not sad, money, it is only paper." nocase
    $s3 = "okikwmntpud4bapt3llkgocxeng3w5sruyoseb3lhz4rcmmcitcv3lyd.onion" nocase
    $s4 = "you must use the Onion browser" nocase
    $s5 = "personal DECRYPTION ID" nocase
    $s6 = "you can consider this experience as a paid security test" nocase

  condition:
    3 of ($s*)
}
