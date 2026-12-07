import json

plc = {
    "name": "PLC-01",
    "ip": "192.168.50.10",
    "zone": "OT",
    "type": "PLC"
}

print(plc)

it_pc = {
    "name": "IT-WS-01",
    "ip": "192.168.10.25",
    "zone": "IT",
    "type": "Workstation"
}

print(it_pc)

assets =[plc, it_pc]

print(assets)

for asset in assets: 
    print(asset["name"], "-", asset["zone"])

for asset in assets:
        if asset["zone"] == "OT":
            print(asset["name"], "ist ein OT-System")
        else:
            print(asset["name"], "ist ein IT-System")

event = {
    "source": "IT-WS-01",
    "destination": "PLC-01",
    "source_zone": "IT",
    "destination_zone": "OT",
    "protocol": "Modbus",
    "action": "READ"
}

print(event)

if (
     event["source_zone"] == "IT"
     and event["destination_zone"] == "OT"
     and event["action"] == "WRITE" 
):
     print("SECURITY ALERT: IT-zu-OT-Schreibzugriff erkannt!")
else:
     print("Kein Security Alert")

events = [
     {
          "source": "IT-WS-01",
          "destination": "PLC-01",
          "source_zone": "IT",
          "destination_zone": "OT",
          "action": "WRITE"
     },
     {
          "source": "IT-WS-01",
          "destination": "PLC-01",
          "source_zone": "IT",
          "destination_zone": "OT",
          "action": "READ"
     },
     {
          "source": "HMI-01",
          "destination": "PLC-01",
          "source_zone": "OT",
          "destination_zone": "OT",
          "action": "WRITE"
     }    
]

print(events)

alert_count = 0
alerts = []

for event in events:
     if (
          event["source_zone"] == "IT"
          and event["destination_zone"] == "OT"
          and event["action"] == "WRITE"
     ):
          alert_count += 1
          alerts.append(event)

          print("SECURITY ALERT:", event["source"], "->", event["destination"])
     else:
          print("Kein Security Alert:", event["source"], "->", event["destination"])

print("Anzahl Security Alerts:", alert_count)
print("Gespeicherte Security Alerts:", alerts)

for alert in alerts:
     print("Quelle:", alert["source"])
     print("Ziel:", alert["destination"])
     print("Aktion:", alert["action"])
     print("--------------------")

print("--- Risikobewertung ---")

for event in events:
     if (
          event["source_zone"] == "IT"
          and event["destination_zone"] == "OT"
          and event["action"] == "WRITE"
     ):
          risk = "HIGH"

     elif (
          event["source_zone"] == "IT"
          and event["destination_zone"] == "OT"
          and event["action"] == "READ"
     ):
          risk = "MEDIUM"

     else:
          risk = "LOW"

     event["risk"] = risk

     print(event["source"], "->", event["destination"], "| Risiko:", risk)

print("--- Events mit Risikobewertung ---")

for event in events:
     print(event["source"], "->", event["destination"], "| Risiko:", event["risk"])

print("--- Kritische Security Events ---")

critical_events = []

for event in events:
     if event["risk"] == "HIGH":
          critical_events.append(event)
          print("KRITISCH:", event["source"], "->", event["destination"])

print("Anzahl kritischer Events:", len(critical_events))

print("--- Details kritischer Security Events ---") 

for event in critical_events:
     print("Quelle:", event["source"])  
     print("Ziel:", event["destination"])
     print("Aktion:", event["action"])
     print("Risiko:", event["risk"])
     print("--------------------")

print("--- Security Events speichern ---")  

with open("critical_events.json", "w", encoding="utf-8") as file:
     json.dump(critical_events, file, indent=4)

print("Kritische Security Events wurden gespeichert.")

print ("--- Gespeicherte Security Events laden ---")

with open("critical_events.json", "r", encoding="utf-8") as file:
     loaded_events = json.load(file)

print("Geladene Security Events", loaded_events)

print ("--- Details geladener Security Events ---")

for event in loaded_events:
     print ("Quelle:", event["source"])
     print ("Ziel:", event["destination"])
     print ("Quellzone:", event["source_zone"])
     print ("Zielzone:", event["destination_zone"])
     print ("Aktion:", event["action"])
     print ("Risiko:", event["risk"])
     print ("----------------------")

print("--- Security-Statistik ---")

high_count = 0
medium_count = 0
low_count = 0

for event in events:
    if event["risk"] == "HIGH":
        high_count += 1
    elif event["risk"] == "MEDIUM":
        medium_count += 1
    elif event["risk"] == "LOW":
        low_count += 1

print("Anzahl aller Events:", len(events))
print("HIGH:", high_count)
print("MEDIUM:", medium_count)
print("LOW:", low_count)

print ("--- Prozentuale Risikoverteilng ---")

total_events = len(events)

if total_events > 0:
     high_percent = (high_count / total_events) * 100
     medium_percent = (medium_count / total_events) * 100
     low_percent = (low_count / total_events) * 100

     print("HIGH:", round(high_percent, 2), "%")
     print("MEDIUM:", round(medium_percent, 2), "%")
     print("LOW:", round(low_percent, 2), "%")
else:
     high_percent = 0
     medium_percent = 0
     low_percent = 0
     print("Keine Secuirty Evnets vorhanden.")

print("--- Gespeicherte Security-Statistik ---")

security_stats = {
     "total_events": total_events,
     "high_count": high_count,
     "medium_count": medium_count,
     "low_count": low_count,
     "high_percent": round(high_percent, 2),
     "medium_percent": round(medium_percent, 2),
     "low_percent": round(low_percent, 2)
}

print(security_stats)

print("--- Security-Statistik speichern ---")

with open("security_stats.json", "w", encoding="utf-8") as file:
     json.dump(security_stats, file, indent=4)

print("Security-Statistik wurde gespeichert.")