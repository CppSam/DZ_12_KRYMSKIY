import pyshark
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from collections import Counter

cap = pyshark.FileCapture('dhcp.pcapng')

ip_list = []
dns_queries = []
dns_timestamps = []

for pkt in cap:
    if hasattr(pkt, 'ip'):
        ip_list.append(pkt.ip.src)
        ip_list.append(pkt.ip.dst)
    if hasattr(pkt, 'dns') and hasattr(pkt.dns, 'qry_name'):
        dns_queries.append(pkt.dns.qry_name)
        dns_timestamps.append(pkt.sniff_time)

cap.close()

print(Counter(ip_list).most_common(10))
print(Counter(dns_queries).most_common(10))

if dns_timestamps:
    time_counts = Counter([t.replace(microsecond=0) for t in dns_timestamps])
    times = sorted(time_counts.keys())
    counts = [time_counts[t] for t in times]

    plt.figure(figsize=(10, 5))
    plt.plot(times, counts, marker='o', linestyle='-')
    plt.gca().xaxis.set_major_formatter(mdates.DateFormatter('%H:%M:%S'))
    plt.title('DNS Requests Over Time')
    plt.xlabel('Time')
    plt.ylabel('Count')
    plt.xticks(rotation=45)
    plt.tight_layout()
    plt.show()