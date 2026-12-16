rule ransomnote_leaknet
{
  meta:
    description = "Detects LeakNet ransomware ransom note (!!!!!___INSTRUCTION___!!!!!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/leaknet"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "LeakNet"

  strings:
    $s1 = "nleakk6sejx45jxtk7x6iyt65hwvfrkifc5v7ertdlwm3gttbpvlvxqd" nocase
    $s2 = "zuoeinyx56bgzp26472nzc35mozvhls6nfo6jviwbrmo3h7mbxnjvbyd" nocase
    $s3 = "All data will be Published at LEAKNET BLOG" nocase
    $s4 = "Message from Recovery Assistance Support" nocase
    $s5 = "Enter the Recovery Support Chat" nocase

  condition:
    any of ($s1, $s2, $s3) or ($s4 and $s5)
}
