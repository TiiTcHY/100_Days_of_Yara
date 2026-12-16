rule ransomnote_blacklock
{
  meta:
    description = "Detects BlackLock ransomware ransom note (HOW_RETURN_YOUR_DATA.TXT, HOW_RETURN_YOUR_DATA_2.TXT, README.<rand>.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blacklock"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "BlackLock"

  strings:
    $o2 = "26ubgm3vvrjawkdyfhvl2d2nhq77nu3zsagbih4yy2zgau5uv5ivfgyd.onion" nocase
    $o3 = "4ozbomcjurd64vgeblkoqeqirvawi3dddswriw6qespscmequmqlshyd.onion" nocase
    $o5 = "zdkexsh2e7yihw5uhg5hpsgq3dois2m5je7lzfagij2y6iw5ptl35gyd.onion" nocase
    $b1 = "encrypted by Black Lock Ransomware" nocase

  condition:
    any of them
}
