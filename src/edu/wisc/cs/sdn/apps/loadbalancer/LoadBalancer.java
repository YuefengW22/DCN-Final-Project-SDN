package edu.wisc.cs.sdn.apps.loadbalancer;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import org.openflow.protocol.OFMatch;
import org.openflow.protocol.OFMessage;
import org.openflow.protocol.OFPacketIn;
import org.openflow.protocol.OFPacketOut;
import org.openflow.protocol.OFPort;
import org.openflow.protocol.OFType;
import org.openflow.protocol.OFOXMFieldType;
import org.openflow.protocol.action.OFAction;
import org.openflow.protocol.action.OFActionOutput;
import org.openflow.protocol.action.OFActionSetField;
import org.openflow.protocol.instruction.OFInstruction;
import org.openflow.protocol.instruction.OFInstructionApplyActions;
import org.openflow.protocol.instruction.OFInstructionGotoTable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.wisc.cs.sdn.apps.sps.IShortestPathSwitching;
import edu.wisc.cs.sdn.apps.util.ArpServer;
import edu.wisc.cs.sdn.apps.util.SwitchCommands;
import net.floodlightcontroller.core.FloodlightContext;
import net.floodlightcontroller.core.IFloodlightProviderService;
import net.floodlightcontroller.core.IOFMessageListener;
import net.floodlightcontroller.core.IOFSwitch;
import net.floodlightcontroller.core.IOFSwitch.PortChangeType;
import net.floodlightcontroller.core.IOFSwitchListener;
import net.floodlightcontroller.core.ImmutablePort;
import net.floodlightcontroller.core.module.FloodlightModuleContext;
import net.floodlightcontroller.core.module.FloodlightModuleException;
import net.floodlightcontroller.core.module.IFloodlightModule;
import net.floodlightcontroller.core.module.IFloodlightService;
import net.floodlightcontroller.devicemanager.IDevice;
import net.floodlightcontroller.devicemanager.IDeviceService;
import net.floodlightcontroller.devicemanager.internal.DeviceManagerImpl;
import net.floodlightcontroller.packet.ARP;
import net.floodlightcontroller.packet.Ethernet;
import net.floodlightcontroller.packet.IPv4;
import net.floodlightcontroller.packet.TCP;
import net.floodlightcontroller.util.MACAddress;

/** Distributed TCP load balancer using OpenFlow table 0. */
public class LoadBalancer implements IFloodlightModule, IOFSwitchListener,
		IOFMessageListener
{
	public static final String MODULE_NAME = LoadBalancer.class.getSimpleName();

	private static final Logger log = LoggerFactory.getLogger(MODULE_NAME);
	private static final short TCP_FLAG_FIN = 0x01;
	private static final short TCP_FLAG_SYN = 0x02;
	private static final short TCP_FLAG_RST = 0x04;
	private static final short TCP_FLAG_ACK = 0x10;
	private static final short IDLE_TIMEOUT = 20;
	private static final short CONTROLLER_PRIORITY = 100;

	private IFloodlightProviderService floodlightProv;
	private IDeviceService deviceProv;
	private IShortestPathSwitching routingApp;
	private byte table;
	private byte routeTable;
	private Map<Integer, LoadBalancerInstance> instances;

	@Override
	public void init(FloodlightModuleContext context)
			throws FloodlightModuleException
	{
		log.info("Initializing {}...", MODULE_NAME);
		Map<String, String> config = context.getConfigParams(this);
		String tableValue = config.get("table");
		if (tableValue == null)
		{
			throw new FloodlightModuleException("Missing table number for "
					+ MODULE_NAME);
		}
		this.table = Byte.parseByte(tableValue.trim());

		this.instances = new HashMap<Integer, LoadBalancerInstance>();
		String instanceConfig = config.get("instances");
		if (instanceConfig == null)
		{
			throw new FloodlightModuleException("Missing instances for "
					+ MODULE_NAME);
		}
		for (String rawInstance : instanceConfig.split(";"))
		{
			String trimmed = rawInstance.trim();
			if (trimmed.length() == 0)
			{
				continue;
			}
			String[] items = trimmed.split("\\s+");
			if (items.length != 3)
			{
				log.error("Ignoring bad instance config: {}", rawInstance);
				continue;
			}
			try
			{
				LoadBalancerInstance instance = new LoadBalancerInstance(
						items[0], items[1], items[2].split(","));
				this.instances.put(Integer.valueOf(instance.getVirtualIP()),
						instance);
				log.info("Added load balancer instance: {}", instance);
			}
			catch (IllegalArgumentException exception)
			{
				log.error("Ignoring invalid instance config: {}", rawInstance,
						exception);
			}
		}
		if (this.instances.isEmpty())
		{
			throw new FloodlightModuleException(
					"No valid load balancer instances were configured");
		}

		this.floodlightProv = context.getServiceImpl(
				IFloodlightProviderService.class);
		this.deviceProv = context.getServiceImpl(IDeviceService.class);
		this.routingApp = context.getServiceImpl(IShortestPathSwitching.class);
		if (this.routingApp == null)
		{
			throw new FloodlightModuleException(
					"Shortest-path routing service is required by LoadBalancer");
		}
		this.routeTable = this.routingApp.getTable();
		if ((this.table & 0xff) >= (this.routeTable & 0xff))
		{
			throw new FloodlightModuleException(
					"LoadBalancer table must precede the routing table");
		}
	}

	@Override
	public void startUp(FloodlightModuleContext context)
			throws FloodlightModuleException
	{
		log.info("Starting {}...", MODULE_NAME);
		this.floodlightProv.addOFSwitchListener(this);
		this.floodlightProv.addOFMessageListener(OFType.PACKET_IN, this);
	}

	@Override
	public void switchAdded(long switchId)
	{
		IOFSwitch sw = this.floodlightProv.getSwitch(switchId);
		if (sw == null)
		{
			return;
		}
		log.info("Installing load-balancer pipeline on switch {}", switchId);
		this.installSwitchRules(sw);
	}

	private void installSwitchRules(IOFSwitch sw)
	{
		List<OFInstruction> gotoRouting = new ArrayList<OFInstruction>();
		gotoRouting.add(new OFInstructionGotoTable(this.routeTable));
		if (!SwitchCommands.installRule(sw, this.table,
				SwitchCommands.DEFAULT_PRIORITY, new OFMatch(), gotoRouting))
		{
			log.error("Failed to install default table rule on {}", sw.getId());
		}

		// All ARP requests reach ArpServer first; it answers real hosts, and this
		// module answers virtual IPs that ArpServer does not know about.
		OFMatch arpMatch = new OFMatch();
		arpMatch.setDataLayerType(Ethernet.TYPE_ARP);
		this.installControllerRule(sw, arpMatch);

		for (Integer virtualIP : this.instances.keySet())
		{
			OFMatch tcpMatch = new OFMatch();
			tcpMatch.setDataLayerType(Ethernet.TYPE_IPv4);
			tcpMatch.setNetworkDestination(virtualIP.intValue());
			tcpMatch.setNetworkProtocol(IPv4.PROTOCOL_TCP);
			this.installControllerRule(sw, tcpMatch);
		}
	}

	private void installControllerRule(IOFSwitch sw, OFMatch match)
	{
		List<OFAction> actions = new ArrayList<OFAction>();
		actions.add(new OFActionOutput(OFPort.OFPP_CONTROLLER));
		List<OFInstruction> instructions = new ArrayList<OFInstruction>();
		instructions.add(new OFInstructionApplyActions(actions));
		if (!SwitchCommands.installRule(sw, this.table,
				CONTROLLER_PRIORITY, match, instructions))
		{
			log.error("Failed to install controller rule on {}", sw.getId());
		}
	}

	@Override
	public net.floodlightcontroller.core.IListener.Command receive(
			IOFSwitch sw, OFMessage msg, FloodlightContext context)
	{
		if (msg.getType() != OFType.PACKET_IN)
		{
			return Command.CONTINUE;
		}
		OFPacketIn packetIn = (OFPacketIn) msg;
		byte[] packetData = packetIn.getPacketData();
		if (packetData == null || packetData.length < 14)
		{
			return Command.CONTINUE;
		}

		Ethernet ethernet = new Ethernet();
		try
		{
			ethernet.deserialize(packetData, 0, packetData.length);
		}
		catch (RuntimeException exception)
		{
			log.warn("Ignoring malformed packet-in", exception);
			return Command.CONTINUE;
		}

		if (ethernet.getEtherType() == Ethernet.TYPE_ARP
				&& ethernet.getPayload() instanceof ARP)
		{
			ARP arp = (ARP) ethernet.getPayload();
			if (arp.getOpCode() == ARP.OP_REQUEST
					&& arp.getProtocolType() == ARP.PROTO_TYPE_IP)
			{
				int targetIP = IPv4.toIPv4Address(
						arp.getTargetProtocolAddress());
				LoadBalancerInstance instance = this.instances.get(
						Integer.valueOf(targetIP));
				if (instance != null)
				{
					this.sendArpReply(sw, packetIn, ethernet, arp, instance);
					return Command.STOP;
				}
			}
			return Command.CONTINUE;
		}

		if (ethernet.getEtherType() != Ethernet.TYPE_IPv4
				|| !(ethernet.getPayload() instanceof IPv4))
		{
			return Command.CONTINUE;
		}
		IPv4 ipv4 = (IPv4) ethernet.getPayload();
		if (ipv4.getProtocol() != IPv4.PROTOCOL_TCP
				|| !(ipv4.getPayload() instanceof TCP))
		{
			return Command.CONTINUE;
		}
		LoadBalancerInstance instance = this.instances.get(
				Integer.valueOf(ipv4.getDestinationAddress()));
		if (instance == null)
		{
			return Command.CONTINUE;
		}

		TCP tcp = (TCP) ipv4.getPayload();
		short flags = tcp.getFlags();
		boolean syn = (flags & TCP_FLAG_SYN) != 0;
		boolean ack = (flags & TCP_FLAG_ACK) != 0;
		if (syn && !ack)
		{
			this.handleNewConnection(sw, packetIn, ethernet, ipv4, tcp,
					instance);
			return Command.STOP;
		}
		if ((flags & TCP_FLAG_RST) == 0)
		{
			this.sendTcpReset(sw, packetIn, ethernet, ipv4, tcp, instance);
		}
		return Command.STOP;
	}

	private void sendArpReply(IOFSwitch sw, OFPacketIn packetIn,
			Ethernet requestEthernet, ARP request,
			LoadBalancerInstance instance)
	{
		byte[] clientMac = request.getSenderHardwareAddress();
		if (clientMac == null || clientMac.length != 6
				|| request.getSenderProtocolAddress() == null)
		{
			return;
		}
		ARP reply = new ARP();
		reply.setHardwareType(ARP.HW_TYPE_ETHERNET);
		reply.setProtocolType(ARP.PROTO_TYPE_IP);
		reply.setHardwareAddressLength((byte) 6);
		reply.setProtocolAddressLength((byte) 4);
		reply.setOpCode(ARP.OP_REPLY);
		reply.setSenderHardwareAddress(instance.getVirtualMAC());
		reply.setSenderProtocolAddress(instance.getVirtualIP());
		reply.setTargetHardwareAddress(clientMac);
		reply.setTargetProtocolAddress(request.getSenderProtocolAddress());

		Ethernet response = new Ethernet();
		response.setSourceMACAddress(instance.getVirtualMAC());
		response.setDestinationMACAddress(clientMac);
		response.setEtherType(Ethernet.TYPE_ARP);
		response.setPayload(reply);
		SwitchCommands.sendPacket(sw, (short) packetIn.getInPort(), response);
		log.debug("Replied to ARP request for {}",
				IPv4.fromIPv4Address(instance.getVirtualIP()));
	}

	/** Serialize new-flow programming so SYN retransmissions keep one backend. */
	private synchronized void handleNewConnection(IOFSwitch currentSwitch,
			OFPacketIn packetIn, Ethernet ethernet, IPv4 ipv4, TCP tcp,
			LoadBalancerInstance instance)
	{
		int backendIP = instance.getNextHostIP();
		byte[] backendMAC = this.getHostMACAddress(backendIP);
		if (backendMAC == null)
		{
			log.warn("No learned MAC for configured backend {}",
					IPv4.fromIPv4Address(backendIP));
			return;
		}

		int clientIP = ipv4.getSourceAddress();
		short clientPort = tcp.getSourcePort();
		short servicePort = tcp.getDestinationPort();
		OFMatch requestMatch = this.connectionMatch(clientIP,
				instance.getVirtualIP(), clientPort, servicePort);
		OFMatch responseMatch = this.connectionMatch(backendIP, clientIP,
				servicePort, clientPort);
		List<OFInstruction> requestInstructions = this.rewriteAndRoute(
				OFOXMFieldType.ETH_DST, backendMAC,
				OFOXMFieldType.IPV4_DST, Integer.valueOf(backendIP));
		List<OFInstruction> responseInstructions = this.rewriteAndRoute(
				OFOXMFieldType.ETH_SRC, instance.getVirtualMAC(),
				OFOXMFieldType.IPV4_SRC,
				Integer.valueOf(instance.getVirtualIP()));

		Map<Long, IOFSwitch> activeSwitches =
				this.floodlightProv.getAllSwitchMap();
		Map<Long, IOFSwitch> switches = activeSwitches == null
				? new HashMap<Long, IOFSwitch>()
				: new HashMap<Long, IOFSwitch>(activeSwitches);
		if (!switches.containsKey(Long.valueOf(currentSwitch.getId())))
		{
			switches.put(Long.valueOf(currentSwitch.getId()), currentSwitch);
		}

		boolean requestInstalledOnCurrent = false;
		int bufferId = packetIn.getBufferId();
		for (IOFSwitch sw : switches.values())
		{
			boolean isCurrent = sw.getId() == currentSwitch.getId();
			int flowBufferId = isCurrent
					? bufferId : OFPacketOut.BUFFER_ID_NONE;
			boolean requestInstalled = SwitchCommands.installRule(sw,
					this.table, SwitchCommands.MAX_PRIORITY, requestMatch,
					requestInstructions, (short) 0, IDLE_TIMEOUT, flowBufferId);
			SwitchCommands.installRule(sw, this.table,
					SwitchCommands.MAX_PRIORITY, responseMatch,
					responseInstructions, (short) 0, IDLE_TIMEOUT);
			if (isCurrent && requestInstalled)
			{
				requestInstalledOnCurrent = true;
			}
		}

		if (bufferId == OFPacketOut.BUFFER_ID_NONE
				|| !requestInstalledOnCurrent)
		{
			// Re-enter table 0 after the new connection rules are in place.
			SwitchCommands.sendPacket(currentSwitch,
					(short) OFPort.OFPP_TABLE.getValue(), ethernet);
		}
		log.info("Assigned " + IPv4.fromIPv4Address(clientIP) + ":"
				+ (clientPort & 0xffff) + " -> "
				+ IPv4.fromIPv4Address(instance.getVirtualIP()) + ":"
				+ (servicePort & 0xffff) + " to backend "
				+ IPv4.fromIPv4Address(backendIP));
	}

	private OFMatch connectionMatch(int sourceIP, int destinationIP,
			short sourcePort, short destinationPort)
	{
		OFMatch match = new OFMatch();
		match.setDataLayerType(Ethernet.TYPE_IPv4);
		match.setNetworkSource(sourceIP);
		match.setNetworkDestination(destinationIP);
		match.setNetworkProtocol(IPv4.PROTOCOL_TCP);
		match.setTransportSource(sourcePort);
		match.setTransportDestination(destinationPort);
		return match;
	}

	private List<OFInstruction> rewriteAndRoute(OFOXMFieldType macField,
			byte[] mac, OFOXMFieldType ipField, Integer ip)
	{
		List<OFAction> actions = new ArrayList<OFAction>();
		actions.add(new OFActionSetField(macField, mac));
		actions.add(new OFActionSetField(ipField, ip));
		List<OFInstruction> instructions = new ArrayList<OFInstruction>();
		instructions.add(new OFInstructionApplyActions(actions));
		instructions.add(new OFInstructionGotoTable(this.routeTable));
		return instructions;
	}

	private byte[] getHostMACAddress(int hostIPAddress)
	{
		Iterator<? extends IDevice> devices = this.deviceProv.queryDevices(
				null, null, hostIPAddress, null, null);
		if (devices == null || !devices.hasNext())
		{
			return null;
		}
		return MACAddress.valueOf(devices.next().getMACAddress()).toBytes();
	}

	private void sendTcpReset(IOFSwitch sw, OFPacketIn packetIn,
			Ethernet requestEthernet, IPv4 requestIP, TCP requestTCP,
			LoadBalancerInstance instance)
	{
		short requestFlags = requestTCP.getFlags();
		boolean incomingAck = (requestFlags & TCP_FLAG_ACK) != 0;
		int sequence = incomingAck ? requestTCP.getAcknowledge() : 0;
		int acknowledge = 0;
		short resetFlags = TCP_FLAG_RST;
		if (!incomingAck)
		{
			int payloadLength = 0;
			if (requestTCP.getPayload() != null)
			{
				payloadLength = requestTCP.getPayload().serialize().length;
			}
			acknowledge = requestTCP.getSequence() + payloadLength;
			if ((requestFlags & TCP_FLAG_SYN) != 0)
			{
				acknowledge++;
			}
			if ((requestFlags & TCP_FLAG_FIN) != 0)
			{
				acknowledge++;
			}
			resetFlags |= TCP_FLAG_ACK;
		}

		TCP resetTCP = new TCP();
		resetTCP.setSourcePort(requestTCP.getDestinationPort());
		resetTCP.setDestinationPort(requestTCP.getSourcePort());
		resetTCP.setSequence(sequence);
		resetTCP.setAcknowledge(acknowledge);
		resetTCP.setFlags(resetFlags);
		resetTCP.setWindowSize((short) 0);

		IPv4 resetIP = new IPv4();
		resetIP.setTtl((byte) 64);
		resetIP.setProtocol(IPv4.PROTOCOL_TCP);
		resetIP.setSourceAddress(instance.getVirtualIP());
		resetIP.setDestinationAddress(requestIP.getSourceAddress());
		resetIP.setPayload(resetTCP);

		Ethernet resetEthernet = new Ethernet();
		resetEthernet.setSourceMACAddress(instance.getVirtualMAC());
		resetEthernet.setDestinationMACAddress(
				requestEthernet.getSourceMACAddress());
		resetEthernet.setEtherType(Ethernet.TYPE_IPv4);
		resetEthernet.setPayload(resetIP);
		SwitchCommands.sendPacket(sw, (short) packetIn.getInPort(),
				resetEthernet);
	}

	@Override
	public void switchRemoved(long switchId)
	{
		// The switch no longer holds flows, so there is nothing to remove.
	}

	@Override
	public void switchActivated(long switchId)
	{
		// Controller role changes are outside this single-controller assignment.
	}

	@Override
	public void switchPortChanged(long switchId, ImmutablePort port,
			PortChangeType type)
	{
		// Load-balancer matches do not depend on switch ports.
	}

	@Override
	public void switchChanged(long switchId)
	{
		// No switch attributes are used by this application.
	}

	@Override
	public Collection<Class<? extends IFloodlightService>> getModuleServices()
	{
		return null;
	}

	@Override
	public Map<Class<? extends IFloodlightService>, IFloodlightService>
			getServiceImpls()
	{
		return null;
	}

	@Override
	public Collection<Class<? extends IFloodlightService>>
			getModuleDependencies()
	{
		Collection<Class<? extends IFloodlightService>> dependencies =
				new ArrayList<Class<? extends IFloodlightService>>();
		dependencies.add(IFloodlightProviderService.class);
		dependencies.add(IDeviceService.class);
		dependencies.add(IShortestPathSwitching.class);
		return dependencies;
	}

	@Override
	public String getName()
	{
		return MODULE_NAME;
	}

	@Override
	public boolean isCallbackOrderingPrereq(OFType type, String name)
	{
		return OFType.PACKET_IN == type
				&& (ArpServer.MODULE_NAME.equals(name)
						|| DeviceManagerImpl.MODULE_NAME.equals(name));
	}

	@Override
	public boolean isCallbackOrderingPostreq(OFType type, String name)
	{
		return false;
	}
}
