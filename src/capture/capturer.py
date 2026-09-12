from scapy.all import sniff, IP, TCP, UDP

def process_packet(packet):
    if IP in packet:
        ip_origen = packet[IP].src
        ip_destino = packet[IP].dst
        longitud = len(packet)

        protocolo = "OTRO"
        puerto_origen = "-"
        puerto_destino = "-"

        if TCP in packet:
            protocolo = "TCP"
            puerto_origen = packet[TCP].sport
            puerto_destino = packet[TCP].dport

        elif UDP in packet:
            protocolo = "UDP"
            puerto_origen = packet[UDP].sport
            puerto_destino = packet[UDP].dport

        print("-------------------------------")
        print(f"IP Origen:", ip_origen)
        print(f"IP Destino:", ip_destino)
        print(f"Protocolo:", protocolo)
        print(f"Puerto origen:", puerto_origen)
        print(f"Puerto destino:", puerto_destino)
        print(f"Longitud:", longitud)

def start_capture():
    print("Capturando paquetes...")
    sniff(prn=process_packet, store=False)

if __name__ == "__main__":
    start_capture()
