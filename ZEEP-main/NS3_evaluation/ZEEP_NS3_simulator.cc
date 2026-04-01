#include "ns3/core-module.h"
#include "ns3/network-module.h"
#include "ns3/mobility-module.h"
#include "ns3/internet-module.h"
#include "ns3/applications-module.h"
#include "ns3/wifi-module.h"
#include "ns3/propagation-module.h"
#include <cmath>
#include <iostream>
#include <fstream>
#include <map>

using namespace ns3;

NS_LOG_COMPONENT_DEFINE("ZeepSimulation");

struct ZoneID {
  int x, y;
  bool operator<(const ZoneID& other) const {
    return std::tie(x, y) < std::tie(other.x, other.y);
  }

  bool operator==(const ZoneID& other) const {
    return x == other.x && y == other.y;
  }
};

struct PacketInfo {
  uint32_t senderId;
  Time sendTime;
  uint32_t receptionCount;
  bool wasReceived;
  uint32_t intendedRecipients;
  ZoneID sentToZone;
};

// ============================================================================
// GLOBAL METRICS
// ============================================================================
uint64_t g_totalPacketsSent = 0;
std::map<uint64_t, PacketInfo> g_packetRegistry;
double g_totalLatency = 0.0;
uint64_t g_totalReceptions = 0;
uint32_t g_keyRequests = 0;
uint32_t g_keyResponses = 0;
std::map<ZoneID, uint32_t> g_zoneKeyGenerations;

// ============================================================================
// REDUNDANT KEY GENERATION TRACKING
// ============================================================================
std::vector<Ptr<class VehicleApp>> g_allVehicleApps;  // Track all vehicle apps globally
uint32_t g_redundantKeyGenerations = 0;     // Count redundant generations

// ============================================================================
// JOIN DELAY TRACKING
// ============================================================================
std::vector<double> g_allJoinDelays;
uint32_t g_totalZoneEntries = 0;

class CustomTimestampTag : public Tag {
 public:
  static TypeId GetTypeId() {
    static TypeId tid = TypeId("TimestampTag")
        .SetParent<Tag>()
        .AddConstructor<CustomTimestampTag>()
        .AddAttribute("Timestamp",
                      "Timestamp when packet was sent",
                      EmptyAttributeValue(),
                      MakeTimeAccessor(&CustomTimestampTag::GetTimestamp),
                      MakeTimeChecker());
    return tid;
  }

  TypeId GetInstanceTypeId() const override { return GetTypeId(); }
  uint32_t GetSerializedSize() const override { return 8; }
  void Serialize(TagBuffer i) const override {
    i.WriteU64(m_timestamp.GetNanoSeconds());
  }
  void Deserialize(TagBuffer i) override {
    m_timestamp = NanoSeconds(i.ReadU64());
  }
  void Print(std::ostream& os) const override {
    os << "Timestamp=" << m_timestamp;
  }

  Time GetTimestamp() const { return m_timestamp; }
  void SetTimestamp(Time time) { m_timestamp = time; }

 private:
  Time m_timestamp;
};

class PacketIdTag : public Tag {
 public:
  PacketIdTag() : m_packetId(0) {}
  PacketIdTag(uint64_t id) : m_packetId(id) {}

  static TypeId GetTypeId() {
    static TypeId tid = TypeId("PacketIdTag")
        .SetParent<Tag>()
        .AddConstructor<PacketIdTag>();
    return tid;
  }

  TypeId GetInstanceTypeId() const override { return GetTypeId(); }
  uint32_t GetSerializedSize() const override { return 8; }
  void Serialize(TagBuffer i) const override { i.WriteU64(m_packetId); }
  void Deserialize(TagBuffer i) override { m_packetId = i.ReadU64(); }
  void Print(std::ostream& os) const override { os << "PacketId=" << m_packetId; }

  uint64_t GetPacketId() const { return m_packetId; }
  void SetPacketId(uint64_t id) { m_packetId = id; }

 private:
  uint64_t m_packetId;
};

class KeyMsgTag : public Tag {
 public:
  enum MsgType { KEY_REQUEST = 1, KEY_RESPONSE = 2 };

  KeyMsgTag() : m_type(KEY_REQUEST), m_zoneX(0), m_zoneY(0) {}
  KeyMsgTag(MsgType type, int zoneX, int zoneY)
      : m_type(type), m_zoneX(zoneX), m_zoneY(zoneY) {}

  static TypeId GetTypeId() {
    static TypeId tid = TypeId("KeyMsgTag")
        .SetParent<Tag>()
        .AddConstructor<KeyMsgTag>();
    return tid;
  }

  TypeId GetInstanceTypeId() const override { return GetTypeId(); }
  uint32_t GetSerializedSize() const override { return 12; }
  void Serialize(TagBuffer i) const override {
    i.WriteU32(static_cast<uint32_t>(m_type));
    i.WriteU32(static_cast<uint32_t>(m_zoneX));
    i.WriteU32(static_cast<uint32_t>(m_zoneY));
  }
  void Deserialize(TagBuffer i) override {
    m_type = static_cast<MsgType>(i.ReadU32());
    m_zoneX = static_cast<int>(i.ReadU32());
    m_zoneY = static_cast<int>(i.ReadU32());
  }
  void Print(std::ostream& os) const override {
    os << "KeyMsgTag(type=" << m_type << ", zone=(" << m_zoneX << "," << m_zoneY << "))";
  }

  void SetType(MsgType type) { m_type = type; }
  MsgType GetType() const { return m_type; }
  void SetZone(int x, int y) {
    m_zoneX = x;
    m_zoneY = y;
  }
  int GetZoneX() const { return m_zoneX; }
  int GetZoneY() const { return m_zoneY; }

 private:
  MsgType m_type;
  int m_zoneX;
  int m_zoneY;
};

const double ZONE_SIZE = 200.0;
const Time KEY_REQUEST_DELAY = MilliSeconds(103.16);
const Time KEY_RESPONSE_DELAY = MilliSeconds(301.37);
const Time CAM_INTERVAL = MilliSeconds(100);
const Time ZONE_KEY_TIMEOUT = Seconds(3);

class VehicleApp : public Application {
 public:
  VehicleApp() : m_socket(nullptr) {}
  void Setup(Ptr<Node> node, uint32_t id);
  std::map<ZoneID, Time> m_zoneEntryTimes;
  std::map<ZoneID, Time> m_zoneKeyAcquiredTimes;
  std::map<ZoneID, Time> m_zoneExitTimes;
  std::map<ZoneID, bool> m_zoneKeys;
  std::set<uint64_t> m_receivedPacketIds;
  std::vector<double> m_vehicleJoinDelays;
  Ptr<Node> m_node;
  ZoneID m_currentZone = {-1, -1};
  ZoneID m_previousZone = {-1, -1};
  uint32_t m_id;

 private:
  virtual void StartApplication() override;
  virtual void StopApplication() override;
  void CheckZone();
  void SendKeyRequest();
  void ReceiveKeyResponse();
  void VerifyAndStoreKey();
  void GenerateOwnKey();
  void SendCAM();
  void ReceiveCAM(Ptr<Socket> socket);

  Ptr<Socket> m_socket;
  Ipv4Address m_address;
  std::map<ZoneID, EventId> m_keyTimers;
  EventId m_camEvent;
  EventId m_checkZoneEvent;
};

void VehicleApp::Setup(Ptr<Node> node, uint32_t id) {
  m_id = id;
  m_node = node;
  m_socket = Socket::CreateSocket(node, UdpSocketFactory::GetTypeId());
  m_socket->SetAllowBroadcast(true);
  m_socket->Bind(InetSocketAddress(Ipv4Address::GetAny(), 9));
  m_socket->SetRecvCallback(MakeCallback(&VehicleApp::ReceiveCAM, this));

  Ptr<Ipv4> ipv4 = node->GetObject<Ipv4>();
  m_address = ipv4->GetAddress(1, 0).GetLocal();
}

void VehicleApp::StartApplication() {
  Simulator::Schedule(Seconds(1.0), &VehicleApp::CheckZone, this);
  m_camEvent = Simulator::Schedule(CAM_INTERVAL, &VehicleApp::SendCAM, this);
}

void VehicleApp::StopApplication() {
  Simulator::Cancel(m_camEvent);
  Simulator::Cancel(m_checkZoneEvent);
  if (m_socket) m_socket->Close();
}

void VehicleApp::CheckZone() {
  Ptr<MobilityModel> mobility = m_node->GetObject<MobilityModel>();
  Vector pos = mobility->GetPosition();
  ZoneID newZone = {(int)(pos.x / ZONE_SIZE), (int)(pos.y / ZONE_SIZE)};

  if (newZone != m_currentZone) {
    if (m_currentZone.x != -1) {
      m_zoneExitTimes[m_currentZone] = Simulator::Now();
      
      if (m_keyTimers.find(m_currentZone) != m_keyTimers.end()) {
        Simulator::Cancel(m_keyTimers[m_currentZone]);
        m_keyTimers.erase(m_currentZone);
      }
    }

    m_previousZone = m_currentZone;
    m_currentZone = newZone;

    g_totalZoneEntries++;

    m_zoneEntryTimes[newZone] = Simulator::Now();

    if (m_zoneKeys.find(newZone) == m_zoneKeys.end()) {
      SendKeyRequest();
      m_keyTimers[newZone] = Simulator::Schedule(
          ZONE_KEY_TIMEOUT, &VehicleApp::GenerateOwnKey, this);
    }
  }

  m_checkZoneEvent = Simulator::Schedule(MilliSeconds(100),
                                        &VehicleApp::CheckZone, this);
}

void VehicleApp::SendKeyRequest() {
  Ptr<Packet> packet = Create<Packet>(8);
  KeyMsgTag tag(KeyMsgTag::KEY_REQUEST, m_currentZone.x, m_currentZone.y);
  packet->AddByteTag(tag);
  m_socket->SendTo(packet, 0, InetSocketAddress(Ipv4Address("255.255.255.255"), 9));
  g_keyRequests++;
}

void VehicleApp::ReceiveKeyResponse() {
  if (m_zoneEntryTimes.find(m_currentZone) != m_zoneEntryTimes.end()) {
    Time keyAcquisitionTime = Simulator::Now();
    Time entryTime = m_zoneEntryTimes[m_currentZone];

    double joinDelayMs = (keyAcquisitionTime - entryTime).GetMilliSeconds();

    if (m_zoneKeyAcquiredTimes.find(m_currentZone) == m_zoneKeyAcquiredTimes.end()) {
      m_zoneKeyAcquiredTimes[m_currentZone] = keyAcquisitionTime;
      m_vehicleJoinDelays.push_back(joinDelayMs);
      g_allJoinDelays.push_back(joinDelayMs);
      NS_LOG_UNCOND("Vehicle " << m_id << " acquired key for Zone("
                               << m_currentZone.x << "," << m_currentZone.y
                               << ") in " << std::fixed << std::setprecision(2)
                               << joinDelayMs << " ms");
    }
  }

  m_zoneKeys[m_currentZone] = true;
  
  if (m_keyTimers.find(m_currentZone) != m_keyTimers.end()) {
    Simulator::Cancel(m_keyTimers[m_currentZone]);
    m_keyTimers.erase(m_currentZone);
  }
}

void VehicleApp::VerifyAndStoreKey() {
  if (m_zoneEntryTimes.find(m_currentZone) != m_zoneEntryTimes.end()) {
    Time keyAcquisitionTime = Simulator::Now();
    Time entryTime = m_zoneEntryTimes[m_currentZone];

    double joinDelayMs = (keyAcquisitionTime - entryTime).GetMilliSeconds();

    if (m_zoneKeyAcquiredTimes.find(m_currentZone) == m_zoneKeyAcquiredTimes.end()) {
      m_zoneKeyAcquiredTimes[m_currentZone] = keyAcquisitionTime;
      m_vehicleJoinDelays.push_back(joinDelayMs);
      g_allJoinDelays.push_back(joinDelayMs);
      NS_LOG_UNCOND("Vehicle " << m_id << " acquired key for Zone("
                               << m_currentZone.x << "," << m_currentZone.y
                               << ") in " << std::fixed << std::setprecision(2)
                               << joinDelayMs << " ms");
    }
  }

  m_zoneKeys[m_currentZone] = true;

  if (m_keyTimers.find(m_currentZone) != m_keyTimers.end()) {
    Simulator::Cancel(m_keyTimers[m_currentZone]);
  }
}

void VehicleApp::GenerateOwnKey() {
  m_zoneKeys[m_currentZone] = true;

  if (m_zoneKeyAcquiredTimes.find(m_currentZone) != m_zoneKeyAcquiredTimes.end()) {
    return;  
  }

  bool hasActiveKeyHolder = false;
  
  for (const auto& otherApp : g_allVehicleApps) {
    if (!otherApp || otherApp->m_id == m_id) {
      continue;  
    }
    
    // Check if other vehicle has the key for this zone
    if (otherApp->m_zoneKeys.find(m_currentZone) != otherApp->m_zoneKeys.end() &&
        otherApp->m_zoneKeys[m_currentZone]) {
      
      // CHECK IF OTHER VEHICLE IS STILL IN THIS ZONE
      if (otherApp->m_currentZone == m_currentZone) {
        hasActiveKeyHolder = true;
        break;
      }
    }
  }

  if (hasActiveKeyHolder) {
    g_redundantKeyGenerations++;
    NS_LOG_WARN("Vehicle " << m_id << " REDUNDANTLY generated key for Zone("
                           << m_currentZone.x << "," << m_currentZone.y
                           << ") - another vehicle still has the key and is in zone");
  }

  if (m_zoneEntryTimes.find(m_currentZone) != m_zoneEntryTimes.end()) {
    Time keyAcquisitionTime = Simulator::Now();
    Time entryTime = m_zoneEntryTimes[m_currentZone];

    double joinDelayMs = (keyAcquisitionTime - entryTime).GetMilliSeconds();

    if (m_zoneKeyAcquiredTimes.find(m_currentZone) == m_zoneKeyAcquiredTimes.end()) {
      m_zoneKeyAcquiredTimes[m_currentZone] = keyAcquisitionTime;
      m_vehicleJoinDelays.push_back(joinDelayMs);
      g_allJoinDelays.push_back(joinDelayMs);
      NS_LOG_WARN("Vehicle " << m_id << " generated own key for Zone("
                             << m_currentZone.x << "," << m_currentZone.y
                             << ") after timeout in " << std::fixed << std::setprecision(2)
                             << joinDelayMs << " ms");
    }
  }

  g_zoneKeyGenerations[m_currentZone]++;
}

void VehicleApp::SendCAM() {
  for (auto& [zone, hasKey] : m_zoneKeys) {
    if (hasKey) {
      Ptr<Packet> packet = Create<Packet>(100);

      CustomTimestampTag txTimeTag;
      txTimeTag.SetTimestamp(Simulator::Now());
      packet->AddByteTag(txTimeTag);

      uint64_t packetId = g_totalPacketsSent++;
      PacketIdTag idTag(packetId);
      packet->AddByteTag(idTag);

      uint32_t intendedRecipients = 0;
      Ptr<MobilityModel> myMobility = m_node->GetObject<MobilityModel>();
      Vector myPos = myMobility->GetPosition();
      ZoneID myZone = {(int)(myPos.x / ZONE_SIZE), (int)(myPos.y / ZONE_SIZE)};
      if (myZone == zone) {
        intendedRecipients = 1;
      }

      PacketInfo info;
      info.senderId = m_id;
      info.sendTime = Simulator::Now();
      info.receptionCount = 0;
      info.wasReceived = false;
      info.intendedRecipients = intendedRecipients;
      info.sentToZone = zone;
      g_packetRegistry[packetId] = info;

      m_socket->SendTo(packet, 0,
                       InetSocketAddress(Ipv4Address("255.255.255.255"), 9));
    }
  }

  m_camEvent = Simulator::Schedule(CAM_INTERVAL, &VehicleApp::SendCAM, this);
}

void VehicleApp::ReceiveCAM(Ptr<Socket> socket) {
  Ptr<Packet> packet;
  Address from;
  while ((packet = socket->RecvFrom(from))) {
    ByteTagIterator it = packet->GetByteTagIterator();
    while (it.HasNext()) {
      ByteTagIterator::Item item = it.Next();

      if (item.GetTypeId() == KeyMsgTag::GetTypeId()) {
        KeyMsgTag tag;
        item.GetTag(tag);

        if (tag.GetType() == KeyMsgTag::KEY_REQUEST) {
          ZoneID reqZone = {tag.GetZoneX(), tag.GetZoneY()};
          if (m_zoneKeys.count(reqZone) && m_zoneKeys[reqZone]) {
            Ptr<Packet> respPacket = Create<Packet>(8);
            KeyMsgTag respTag(KeyMsgTag::KEY_RESPONSE, reqZone.x, reqZone.y);
            respPacket->AddByteTag(respTag);
            m_socket->SendTo(respPacket, 0, from);
            g_keyResponses++;
          }
        } else if (tag.GetType() == KeyMsgTag::KEY_RESPONSE) {
          ZoneID respZone = {tag.GetZoneX(), tag.GetZoneY()};
          if (respZone == m_currentZone) {
            ReceiveKeyResponse();
          }
        }
      } else if (item.GetTypeId() == CustomTimestampTag::GetTypeId()) {
        CustomTimestampTag rxTag;
        item.GetTag(rxTag);
        Time latency = Simulator::Now() - rxTag.GetTimestamp();
        g_totalLatency += latency.GetMilliSeconds();
        g_totalReceptions++;
      } else if (item.GetTypeId() == PacketIdTag::GetTypeId()) {
        PacketIdTag idTag;
        item.GetTag(idTag);
        uint64_t packetId = idTag.GetPacketId();

        if (m_receivedPacketIds.find(packetId) == m_receivedPacketIds.end()) {
          m_receivedPacketIds.insert(packetId);

          if (g_packetRegistry.find(packetId) != g_packetRegistry.end()) {
            g_packetRegistry[packetId].receptionCount++;
            g_packetRegistry[packetId].wasReceived = true;
          }
        }
      }
    }
  }
}

int main(int argc, char *argv[]) {
  uint32_t numVehicles = 100;
  double simTime = 600.0;
  double areaSize = 10000.0;
  double zoneSize = 200.0;
  double minSpeed = 20.0;
  double maxSpeed = 60.0;
  double packetErrorRate = 0.01;
  std::string outputFile = "zeep_simulation_results.txt";

  CommandLine cmd;
  cmd.AddValue("numVehicles", "Number of vehicles", numVehicles);
  cmd.AddValue("simTime", "Simulation time in seconds", simTime);
  cmd.AddValue("areaSize", "Simulation area size in meters", areaSize);
  cmd.AddValue("zoneSize", "Zone size in meters", zoneSize);
  cmd.AddValue("minSpeed", "Minimum vehicle speed in km/h", minSpeed);
  cmd.AddValue("maxSpeed", "Maximum vehicle speed in km/h", maxSpeed);
  cmd.AddValue("packetErrorRate", "Packet error rate", packetErrorRate);
  cmd.AddValue("outputFile", "Output results file", outputFile);
  cmd.Parse(argc, argv);

  WifiHelper wifi;
  wifi.SetStandard(WIFI_STANDARD_80211p);
  wifi.SetRemoteStationManager("ns3::ConstantRateWifiManager",
                                "DataMode", StringValue("OfdmRate6MbpsBW10MHz"),
                                "ControlMode", StringValue("OfdmRate6MbpsBW10MHz"));

  YansWifiChannelHelper channel;
  channel.SetPropagationDelay("ns3::ConstantSpeedPropagationDelayModel");
  channel.AddPropagationLoss("ns3::RangePropagationLossModel",
                              "MaxRange", DoubleValue(400.0));

  YansWifiPhyHelper phy;
  phy.Set("RxNoiseFigure", DoubleValue(7.0));
  phy.Set("TxPowerStart", DoubleValue(23.0));
  phy.Set("TxPowerEnd", DoubleValue(23.0));
  phy.SetChannel(channel.Create());

  WifiMacHelper mac;
  mac.SetType("ns3::AdhocWifiMac");

  NodeContainer vehicles;
  vehicles.Create(numVehicles);

  MobilityHelper mobility;
  mobility.SetMobilityModel("ns3::WaypointMobilityModel");
  mobility.SetPositionAllocator("ns3::RandomRectanglePositionAllocator",
                                 "X", StringValue("ns3::UniformRandomVariable[Min=0.0|Max=" + std::to_string(areaSize) + "]"),
                                 "Y", StringValue("ns3::UniformRandomVariable[Min=0.0|Max=" + std::to_string(areaSize) + "]"));
  mobility.Install(vehicles);

  Ptr<UniformRandomVariable> speedRng = CreateObject<UniformRandomVariable>();
  speedRng->SetAttribute("Min", DoubleValue(minSpeed));
  speedRng->SetAttribute("Max", DoubleValue(maxSpeed));

  for (uint32_t i = 0; i < vehicles.GetN(); ++i) {
    Ptr<Node> node = vehicles.Get(i);
    Ptr<WaypointMobilityModel> mob = node->GetObject<WaypointMobilityModel>();
    Vector initialPos = node->GetObject<MobilityModel>()->GetPosition();
    double speed = speedRng->GetValue();
    double travelTime = 1500.0 / speed;

    mob->AddWaypoint(Waypoint(Seconds(0), initialPos));
    mob->AddWaypoint(Waypoint(Seconds(travelTime),
                               Vector(initialPos.x + 1500, initialPos.y, 0)));
  }

  NetDeviceContainer devices = wifi.Install(phy, mac, vehicles);

  InternetStackHelper internet;
  internet.Install(vehicles);

  Ipv4AddressHelper ipv4;
  ipv4.SetBase("10.1.0.0", "255.255.0.0");
  ipv4.Assign(devices);

  for (uint32_t i = 0; i < vehicles.GetN(); ++i) {
    Ptr<VehicleApp> app = CreateObject<VehicleApp>();
    app->Setup(vehicles.Get(i), i);
    vehicles.Get(i)->AddApplication(app);
    app->SetStartTime(Seconds(0));
    app->SetStopTime(Seconds(simTime));

    Ptr<WaypointMobilityModel> mob = vehicles.Get(i)->GetObject<WaypointMobilityModel>();
    Vector pos = mob->GetPosition();
    ZoneID initialZone = {(int)(pos.x / zoneSize), (int)(pos.y / zoneSize)};
    app->m_zoneKeys[initialZone] = true;
    app->m_currentZone = initialZone;
    
    // ADD ALL APPS TO GLOBAL VECTOR FOR REDUNDANCY CHECKING
    g_allVehicleApps.push_back(app);
  }

  std::ofstream resultsFile;
  resultsFile.open(outputFile, std::ios::app);

  Simulator::Schedule(Seconds(simTime), [&vehicles, &resultsFile, simTime]() {
    double latency = (g_totalReceptions > 0) ? g_totalLatency / g_totalReceptions : 0;
    NS_LOG_UNCOND("\n--- METRIC 1: LATENCY ---");
    NS_LOG_UNCOND("Average End-to-End Latency: " << std::fixed << std::setprecision(4)
                                                   << latency << " ms");
    resultsFile << "\n--- METRIC 1: LATENCY ---" << std::endl;
    resultsFile << "Average End-to-End Latency: " << std::fixed << std::setprecision(4)
                << latency << " ms" << std::endl;

    uint64_t totalPacketsReceived = 0;
    uint64_t totalPacketsWithIntendedRecipients = 0;
    
    for (const auto& [packetId, info] : g_packetRegistry) {
      if (info.intendedRecipients > 0) {
        totalPacketsWithIntendedRecipients++;
        if (info.receptionCount > 0) {
          totalPacketsReceived++;
        }
      }
    }

    uint64_t packetLosses = totalPacketsWithIntendedRecipients - totalPacketsReceived;

    double throughput = (simTime > 0) ? (g_totalPacketsSent * 100.0 * 8.0 / (simTime * 1e6)) : 0;
    NS_LOG_UNCOND("\n--- METRIC 2: THROUGHPUT ---");
    NS_LOG_UNCOND("Network Throughput: " << std::fixed << std::setprecision(4)
                                                                   << throughput << " Mbps");
    resultsFile << "\n--- METRIC 2: THROUGHPUT ---" << std::endl;
    resultsFile << "Network Throughput: " << std::fixed << std::setprecision(4)
                << throughput << " Mbps" << std::endl;

    double pdr = (totalPacketsWithIntendedRecipients > 0) ?
                 (static_cast<double>(totalPacketsReceived) / totalPacketsWithIntendedRecipients) : 0;

    NS_LOG_UNCOND("\n--- METRIC 3: PACKET LOSSES ---");
    NS_LOG_UNCOND("Total CAMs Sent: " << g_totalPacketsSent);
    NS_LOG_UNCOND("CAMs with Intended Recipients in Zone: " << totalPacketsWithIntendedRecipients);
    NS_LOG_UNCOND("CAMs Received by At Least 1 Vehicle: " << totalPacketsReceived);
    NS_LOG_UNCOND("Total Network Losses: " << packetLosses);
    NS_LOG_UNCOND("Network PDR: " << std::fixed << std::setprecision(4) << pdr);

    resultsFile << "\n--- METRIC 3: PACKET LOSSES ---" << std::endl;
    resultsFile << "Total CAMs Sent: " << g_totalPacketsSent << std::endl;
    resultsFile << "CAMs with Intended Recipients in Zone: " << totalPacketsWithIntendedRecipients << std::endl;
    resultsFile << "CAMs Received by At Least 1 Vehicle: " << totalPacketsReceived << std::endl;
    resultsFile << "Total Network Losses: " << packetLosses << std::endl;
    resultsFile << "Network PDR: " << std::fixed << std::setprecision(4) << pdr << std::endl;

    double totalDelayedTime = 0.0;
    double totalZoneResidenceTime = 0.0;

    for (uint32_t i = 0; i < vehicles.GetN(); ++i) {
      Ptr<VehicleApp> app = vehicles.Get(i)->GetApplication(0)->GetObject<VehicleApp>();
      if (app) {
        for (const auto& [zone, entryTime] : app->m_zoneEntryTimes) {
          Time exitTime = Simulator::Now();
          if (app->m_zoneExitTimes.count(zone)) {
            exitTime = app->m_zoneExitTimes[zone];
          }

          if (exitTime > entryTime) {
            Time residence = exitTime - entryTime;
            Time delayedTime = residence;

            if (app->m_zoneKeyAcquiredTimes.count(zone)) {
              Time keyAcquiredTime = app->m_zoneKeyAcquiredTimes[zone];
              if (keyAcquiredTime < exitTime && keyAcquiredTime > entryTime) {
                delayedTime = keyAcquiredTime - entryTime;
              }
            }

            totalDelayedTime += delayedTime.GetSeconds();
            totalZoneResidenceTime += residence.GetSeconds();
          }
        }
      }
    }

    double delayedJoinImpact = (totalZoneResidenceTime > 0) ?
                               (totalDelayedTime / totalZoneResidenceTime) : 0;

    NS_LOG_UNCOND("\n--- METRIC 4: DELAYED JOIN IMPACT ---");
    NS_LOG_UNCOND("Delayed Join Impact Ratio: " << std::fixed << std::setprecision(4)
                                                  << delayedJoinImpact);
    resultsFile << "\n--- METRIC 4: DELAYED JOIN IMPACT ---" << std::endl;
    resultsFile << "Delayed Join Impact Ratio: " << std::fixed << std::setprecision(4)
                << delayedJoinImpact << std::endl;

    uint32_t totalControlMessages = g_keyRequests + g_keyResponses;
    double controlToCamRatio = (g_totalPacketsSent > 0) ?
                               (static_cast<double>(totalControlMessages) / g_totalPacketsSent) : 0;

    NS_LOG_UNCOND("\n--- METRIC 5: CONTROL-TO-CAM RATIO ---");
    NS_LOG_UNCOND("Total Key Requests: " << g_keyRequests);
    NS_LOG_UNCOND("Total Key Responses: " << g_keyResponses);
    NS_LOG_UNCOND("Total Control Messages: " << totalControlMessages);
    NS_LOG_UNCOND("Total CAMs: " << g_totalPacketsSent);
    NS_LOG_UNCOND("Control-to-CAM Ratio: " << std::fixed << std::setprecision(4)
                                            << controlToCamRatio);

    resultsFile << "\n--- METRIC 5: CONTROL-TO-CAM RATIO ---" << std::endl;
    resultsFile << "Total Key Requests: " << g_keyRequests << std::endl;
    resultsFile << "Total Key Responses: " << g_keyResponses << std::endl;
    resultsFile << "Total Control Messages: " << totalControlMessages << std::endl;
    resultsFile << "Total CAMs: " << g_totalPacketsSent << std::endl;
    resultsFile << "Control-to-CAM Ratio: " << std::fixed << std::setprecision(4)
                << controlToCamRatio << std::endl;

    double avgJoinDelay = 0.0;
    double minJoinDelay = std::numeric_limits<double>::max();
    double maxJoinDelay = 0.0;

    if (!g_allJoinDelays.empty()) {
      for (double delay : g_allJoinDelays) {
        avgJoinDelay += delay;
        if (delay < minJoinDelay) minJoinDelay = delay;
        if (delay > maxJoinDelay) maxJoinDelay = delay;
      }
      avgJoinDelay /= g_allJoinDelays.size();
    } else {
      minJoinDelay = 0.0;
    }

    NS_LOG_UNCOND("\n--- JOIN DELAY ---");
    NS_LOG_UNCOND("Total Zone Entries: " << g_totalZoneEntries);
    NS_LOG_UNCOND("Total Join Delay Measurements: " << g_allJoinDelays.size());
    NS_LOG_UNCOND("Average Join Delay: " << std::fixed << std::setprecision(4)
                                          << avgJoinDelay << " ms");
    NS_LOG_UNCOND("Min Join Delay: " << std::fixed << std::setprecision(4)
                                      << minJoinDelay << " ms");
    NS_LOG_UNCOND("Max Join Delay: " << std::fixed << std::setprecision(4)
                                      << maxJoinDelay << " ms");

    resultsFile << "\n--- JOIN DELAY ---" << std::endl;
    resultsFile << "Total Zone Entries: " << g_totalZoneEntries << std::endl;
    resultsFile << "Total Join Delay Measurements: " << g_allJoinDelays.size() << std::endl;
    resultsFile << "Average Join Delay: " << std::fixed << std::setprecision(4)
                << avgJoinDelay << " ms" << std::endl;
    resultsFile << "Min Join Delay: " << std::fixed << std::setprecision(4)
                << minJoinDelay << " ms" << std::endl;
    resultsFile << "Max Join Delay: " << std::fixed << std::setprecision(4)
                << maxJoinDelay << " ms" << std::endl;

    uint32_t totalKeyGenerations = 0;
    for (const auto& [zone, count] : g_zoneKeyGenerations) {
      totalKeyGenerations += count;
    }

    double redundantKeyGenRatio = (totalKeyGenerations > 0) ?
                     (static_cast<double>(g_redundantKeyGenerations) / totalKeyGenerations) : 0;

    NS_LOG_UNCOND("\n--- REDUNDANT KEY GENERATION RATIO ---");
    NS_LOG_UNCOND("Total Key Generations: " << totalKeyGenerations);
    NS_LOG_UNCOND("Redundant Key Generations: " << g_redundantKeyGenerations);
    NS_LOG_UNCOND("Redundant Key Gen Ratio: " << std::fixed << std::setprecision(4)
                                               << redundantKeyGenRatio);

    resultsFile << "\n--- REDUNDANT KEY GENERATION RATIO ---" << std::endl;
    resultsFile << "Total Key Generations: " << totalKeyGenerations << std::endl;
    resultsFile << "Redundant Key Generations: " << g_redundantKeyGenerations << std::endl;
    resultsFile << "Redundant Key Gen Ratio: " << std::fixed << std::setprecision(4)
                << redundantKeyGenRatio << std::endl;

    resultsFile << "\n====================================" << std::endl << std::endl;
    resultsFile.close();
  });

  Simulator::Stop(Seconds(simTime));
  Simulator::Run();
  Simulator::Destroy();

  return 0;
}
