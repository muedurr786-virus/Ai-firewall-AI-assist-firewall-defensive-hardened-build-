pip install -r requirements.txt        # Windows: also install Npcap first

python ai_firewall.py selftest         # 1. offline check - nothing touches the network
python ai_firewall.py train data       # 2. train (after downloading CIC-IDS2017 CSVs into data/)
sudo python ai_firewall.py             # 3. MONITOR mode - alerts only, cannot block
sudo python ai_firewall.py enforce     # 4. only after you reviewed the alerts

Linux / macOS:

mkdir -p ai-firewall/data     # save the files inside, then:
chmod +x ai-firewall/*.sh ai-firewall/*.py
zip -r ai-firewall.zip ai-firewall

# Linux
sudo apt install python3-pip
pip install scapy scikit-learn pandas numpy joblib

# Windows: install Npcap (https://npcap.com) first, same pip packages, run terminal as Administrator

How it works

Wi-Fi/Ethernet → [Passive sniffer: scapy] → [Flow features] → [ML model + port-scan heuristic]
                                                          ↓
                                  ALERT (default) or BLOCK via iptables/Windows Firewall