package edu.wisc.cs.sdn.apps.sps;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.openflow.protocol.OFMatch;
import org.openflow.protocol.OFPort;
import org.openflow.protocol.action.OFAction;
import org.openflow.protocol.action.OFActionOutput;
import org.openflow.protocol.instruction.OFInstruction;
import org.openflow.protocol.instruction.OFInstructionApplyActions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import edu.wisc.cs.sdn.apps.util.Host;
import edu.wisc.cs.sdn.apps.util.SwitchCommands;
import net.floodlightcontroller.core.IFloodlightProviderService;
import net.floodlightcontroller.core.IOFSwitch;
import net.floodlightcontroller.core.IOFSwitch.PortChangeType;
import net.floodlightcontroller.core.IOFSwitchListener;
import net.floodlightcontroller.core.ImmutablePort;
import net.floodlightcontroller.core.module.FloodlightModuleContext;
import net.floodlightcontroller.core.module.FloodlightModuleException;
import net.floodlightcontroller.core.module.IFloodlightModule;
import net.floodlightcontroller.core.module.IFloodlightService;
import net.floodlightcontroller.devicemanager.IDevice;
import net.floodlightcontroller.devicemanager.IDeviceListener;
import net.floodlightcontroller.devicemanager.IDeviceService;
import net.floodlightcontroller.linkdiscovery.ILinkDiscoveryListener;
import net.floodlightcontroller.linkdiscovery.ILinkDiscoveryService;
import net.floodlightcontroller.packet.Ethernet;
import net.floodlightcontroller.routing.Link;
import net.floodlightcontroller.util.MACAddress;

/**
 * Installs shortest-path forwarding rules for every discovered host.
 *
 * Links have equal weight, so Dijkstra's algorithm returns a minimum-hop path.
 * The table is recomputed after topology and device events. Only rules that
 * this module previously installed are removed during a recomputation.
 */
public class ShortestPathSwitching implements IFloodlightModule,
		IOFSwitchListener, ILinkDiscoveryListener, IDeviceListener,
		IShortestPathSwitching
{
	public static final String MODULE_NAME =
			ShortestPathSwitching.class.getSimpleName();

	private static final Logger log = LoggerFactory.getLogger(MODULE_NAME);

	private IFloodlightProviderService floodlightProv;
	private ILinkDiscoveryService linkDiscProv;
	private IDeviceService deviceProv;
	private byte table;
	private Map<Long, Host> knownHosts;
	private Set<Long> installedDestinationMacs;

	private static class QueueEntry implements Comparable<QueueEntry>
	{
		private final long switchId;
		private final int distance;

		private QueueEntry(long switchId, int distance)
		{
			this.switchId = switchId;
			this.distance = distance;
		}

		@Override
		public int compareTo(QueueEntry other)
		{
			if (this.distance != other.distance)
			{
				return this.distance < other.distance ? -1 : 1;
			}
			return this.switchId < other.switchId ? -1
					: (this.switchId == other.switchId ? 0 : 1);
		}
	}

	@Override
	public void init(FloodlightModuleContext context)
			throws FloodlightModuleException
	{
		log.info("Initializing {}...", MODULE_NAME);
		Map<String, String> config = context.getConfigParams(this);
		String configuredTable = config.get("table");
		if (configuredTable == null)
		{
			throw new FloodlightModuleException(
					"Missing table number for " + MODULE_NAME);
		}
		this.table = Byte.parseByte(configuredTable.trim());
		this.floodlightProv = context.getServiceImpl(
				IFloodlightProviderService.class);
		this.linkDiscProv = context.getServiceImpl(ILinkDiscoveryService.class);
		this.deviceProv = context.getServiceImpl(IDeviceService.class);
		this.knownHosts = new HashMap<Long, Host>();
		this.installedDestinationMacs = new HashSet<Long>();

	}

	@Override
	public void startUp(FloodlightModuleContext context)
			throws FloodlightModuleException
	{
		log.info("Starting {}...", MODULE_NAME);
		this.floodlightProv.addOFSwitchListener(this);
		this.linkDiscProv.addListener(this);
		this.deviceProv.addListener(this);
		this.recomputeRoutes("startup");
	}

	@Override
	public byte getTable()
	{
		return this.table;
	}

	private void rememberDevice(IDevice device)
	{
		Host host = new Host(device, this.floodlightProv);
		if (host.getIPv4Address() == null)
		{
			this.knownHosts.remove(device.getMACAddress());
			return;
		}
		this.knownHosts.put(device.getMACAddress(), host);
	}

	private Map<Long, IOFSwitch> getSwitches()
	{
		return this.floodlightProv.getAllSwitchMap();
	}

	private Collection<Link> getLinks()
	{
		return this.linkDiscProv.getLinks().keySet();
	}

	/** Build an undirected adjacency map with the egress port at each endpoint. */
	private Map<Long, Map<Long, Integer>> buildGraph(
			Map<Long, IOFSwitch> switches)
	{
		Map<Long, Map<Long, Integer>> graph =
				new HashMap<Long, Map<Long, Integer>>();
		for (Long switchId : switches.keySet())
		{
			graph.put(switchId, new TreeMap<Long, Integer>());
		}

		for (Link link : this.getLinks())
		{
			Long src = Long.valueOf(link.getSrc());
			Long dst = Long.valueOf(link.getDst());
			if (src.equals(dst)
					|| !switches.containsKey(src) || !switches.containsKey(dst))
			{
				continue;
			}
			this.addEdge(graph, src, dst, link.getSrcPort());
			this.addEdge(graph, dst, src, link.getDstPort());
		}
		return graph;
	}

	private void addEdge(Map<Long, Map<Long, Integer>> graph,
			Long from, Long to, int port)
	{
		Map<Long, Integer> neighbors = graph.get(from);
		if (neighbors == null)
		{
			return;
		}
		Integer current = neighbors.get(to);
		if (current == null || port < current.intValue())
		{
			neighbors.put(to, Integer.valueOf(port));
		}
	}

	/** Return each switch's first egress port on a minimum-hop path to dest. */
	private Map<Long, Integer> shortestPathTree(long dest,
			Map<Long, Map<Long, Integer>> graph)
	{
		Long destId = Long.valueOf(dest);
		if (!graph.containsKey(destId))
		{
			return Collections.<Long, Integer>emptyMap();
		}

		Map<Long, Integer> distances = new HashMap<Long, Integer>();
		Map<Long, Integer> nextHopPorts = new HashMap<Long, Integer>();
		PriorityQueue<QueueEntry> queue =
				new PriorityQueue<QueueEntry>();
		distances.put(destId, Integer.valueOf(0));
		nextHopPorts.put(destId, Integer.valueOf(0));
		queue.add(new QueueEntry(dest, 0));

		while (!queue.isEmpty())
		{
			QueueEntry entry = queue.remove();
			Long current = Long.valueOf(entry.switchId);
			Integer knownDistance = distances.get(current);
			if (knownDistance == null
					|| entry.distance != knownDistance.intValue())
			{
				continue;
			}
			Map<Long, Integer> neighbors = graph.get(current);
			List<Long> ordered = new ArrayList<Long>(neighbors.keySet());
			Collections.sort(ordered, new Comparator<Long>()
			{
				@Override
				public int compare(Long left, Long right)
				{
					return left.compareTo(right);
				}
			});

			for (Long neighbor : ordered)
			{
				Integer reversePort = graph.get(neighbor).get(current);
				if (reversePort == null)
				{
					continue;
				}
				int candidateDistance = entry.distance + 1;
				Integer previousDistance = distances.get(neighbor);
				if (previousDistance == null
						|| candidateDistance < previousDistance.intValue())
				{
					distances.put(neighbor,
							Integer.valueOf(candidateDistance));
					nextHopPorts.put(neighbor, reversePort);
					queue.add(new QueueEntry(neighbor.longValue(),
							candidateDistance));
				}
			}
		}
		return nextHopPorts;
	}

	/** Replaces this module's destination rules using the latest topology. */
	private synchronized void recomputeRoutes(String reason)
	{
		Map<Long, IOFSwitch> switches = this.getSwitches();
		if (switches == null)
		{
			return;
		}
		for (IOFSwitch sw : switches.values())
		{
			SwitchCommands.removeRules(sw, this.table,
					this.broadcastMatch());
			OFMatch arpMatch = new OFMatch();
			arpMatch.setDataLayerType(Ethernet.TYPE_ARP);
			SwitchCommands.removeRules(sw, this.table, arpMatch);
			for (Long oldMac : this.installedDestinationMacs)
			{
				SwitchCommands.removeRules(sw, this.table,
						this.routeMatch(oldMac.longValue()));
			}
		}
		this.installedDestinationMacs.clear();

		Map<Long, Map<Long, Integer>> graph = this.buildGraph(switches);
		int installed = 0;
		for (Host host : this.knownHosts.values())
		{
			if (!host.isAttachedToSwitch() || host.getPort() == null
					|| host.getSwitch() == null)
			{
				continue;
			}
			long destinationSwitch = host.getSwitch().getId();
			long destinationMac = host.getMACAddress();
			Map<Long, Integer> nextHopPorts =
					this.shortestPathTree(destinationSwitch, graph);
			boolean installedForHost = false;
			for (Map.Entry<Long, IOFSwitch> entry : switches.entrySet())
			{
				long sourceSwitch = entry.getKey().longValue();
				Integer port;
				if (sourceSwitch == destinationSwitch)
				{
					port = host.getPort();
				}
				else
				{
					port = nextHopPorts.get(Long.valueOf(sourceSwitch));
				}
				if (port == null || port.intValue() <= 0)
				{
					continue;
				}

				List<OFAction> actions = new ArrayList<OFAction>();
				actions.add(new OFActionOutput(port.intValue()));
				List<OFInstruction> instructions =
						new ArrayList<OFInstruction>();
				instructions.add(new OFInstructionApplyActions(actions));
				SwitchCommands.installRule(entry.getValue(), this.table,
						SwitchCommands.DEFAULT_PRIORITY,
						this.routeMatch(destinationMac), instructions);
				installed++;
				installedForHost = true;
			}
			if (installedForHost)
			{
				this.installedDestinationMacs.add(
						Long.valueOf(destinationMac));
			}
		}
		this.installBroadcastTreeRules(switches, graph);
		log.info("Recomputed routes after " + reason + ": " + installed
				+ " host rules across " + switches.size() + " switches");
	}

	/**
	 * Build a deterministic spanning forest and return the tree/host egress
	 * ports used for loop-free Ethernet broadcast forwarding.
	 */
	private Map<Long, Set<Integer>> buildBroadcastTreePorts(
			Map<Long, Map<Long, Integer>> graph)
	{
		Map<Long, Set<Integer>> treePorts =
				new HashMap<Long, Set<Integer>>();
		List<Long> roots = new ArrayList<Long>(graph.keySet());
		Collections.sort(roots);
		for (Long switchId : roots)
		{
			treePorts.put(switchId, new TreeSet<Integer>());
		}

		// Every active host link is a tree leaf and therefore an egress port.
		for (Host host : this.knownHosts.values())
		{
			if (!host.isAttachedToSwitch() || host.getPort() == null
					|| host.getSwitch() == null)
			{
				continue;
			}
			Set<Integer> ports = treePorts.get(
					Long.valueOf(host.getSwitch().getId()));
			if (ports != null && host.getPort().intValue() > 0)
			{
				ports.add(host.getPort());
			}
		}

		Set<Long> visited = new HashSet<Long>();
		for (Long root : roots)
		{
			if (!visited.add(root))
			{
				continue;
			}
			List<Long> queue = new ArrayList<Long>();
			queue.add(root);
			for (int index = 0; index < queue.size(); index++)
			{
				Long current = queue.get(index);
				Map<Long, Integer> neighbors = graph.get(current);
				for (Long neighbor : neighbors.keySet())
				{
					if (!visited.add(neighbor))
					{
						continue;
					}
					Integer forwardPort = neighbors.get(neighbor);
					Integer reversePort = graph.get(neighbor).get(current);
					if (forwardPort != null && reversePort != null)
					{
						treePorts.get(current).add(forwardPort);
						treePorts.get(neighbor).add(reversePort);
						queue.add(neighbor);
					}
				}
			}
		}
		return treePorts;
	}

	/** Install per-ingress broadcast rules; non-tree links explicitly drop. */
	private void installBroadcastTreeRules(
			Map<Long, IOFSwitch> switches,
			Map<Long, Map<Long, Integer>> graph)
	{
		Map<Long, Set<Integer>> treePorts =
				this.buildBroadcastTreePorts(graph);
		for (Map.Entry<Long, IOFSwitch> entry : switches.entrySet())
		{
			Long switchId = entry.getKey();
			Set<Integer> allPorts = new TreeSet<Integer>();
			Map<Long, Integer> neighbors = graph.get(switchId);
			if (neighbors != null)
			{
				allPorts.addAll(neighbors.values());
			}
			for (Host host : this.knownHosts.values())
			{
				if (host.isAttachedToSwitch() && host.getPort() != null
						&& host.getSwitch() != null
						&& host.getSwitch().getId() == switchId.longValue()
						&& host.getPort().intValue() > 0)
				{
					allPorts.add(host.getPort());
				}
			}

			Set<Integer> outgoingPorts = treePorts.get(switchId);
			for (Integer ingressPort : allPorts)
			{
				OFMatch match = this.broadcastMatch();
				match.setInPort(ingressPort.intValue());
				List<OFAction> actions = new ArrayList<OFAction>();
				if (outgoingPorts != null && outgoingPorts.contains(ingressPort))
				{
					for (Integer egressPort : outgoingPorts)
					{
						if (!egressPort.equals(ingressPort))
						{
							actions.add(new OFActionOutput(
									egressPort.intValue()));
						}
					}
				}
				List<OFInstruction> instructions =
						new ArrayList<OFInstruction>();
				if (!actions.isEmpty())
				{
					instructions.add(new OFInstructionApplyActions(actions));
				}
				SwitchCommands.installRule(entry.getValue(), this.table,
						SwitchCommands.DEFAULT_PRIORITY, match, instructions);
			}

			// ARP stays controller-managed by ArpServer; the broadcast tree
			// forwards other Ethernet broadcasts without creating loops.
			OFMatch arpMatch = new OFMatch();
			arpMatch.setDataLayerType(Ethernet.TYPE_ARP);
			List<OFAction> arpActions = new ArrayList<OFAction>();
			arpActions.add(new OFActionOutput(OFPort.OFPP_CONTROLLER));
			List<OFInstruction> arpInstructions =
					new ArrayList<OFInstruction>();
			arpInstructions.add(new OFInstructionApplyActions(arpActions));
			SwitchCommands.installRule(entry.getValue(), this.table,
					SwitchCommands.MAX_PRIORITY, arpMatch, arpInstructions);
		}
	}

	private OFMatch broadcastMatch()
	{
		OFMatch match = new OFMatch();
		match.setDataLayerDestination(
				new byte[] {-1, -1, -1, -1, -1, -1});
		return match;
	}

	private OFMatch routeMatch(long destinationMac)
	{
		OFMatch match = new OFMatch();
		match.setDataLayerType(Ethernet.TYPE_IPv4);
		match.setDataLayerDestination(
				MACAddress.valueOf(destinationMac).toBytes());
		return match;
	}

	@Override
	public synchronized void deviceAdded(IDevice device)
	{
		this.rememberDevice(device);
		this.recomputeRoutes("host added");
	}

	@Override
	public synchronized void deviceRemoved(IDevice device)
	{
		this.knownHosts.remove(device.getMACAddress());
		this.recomputeRoutes("host removed");
	}

	@Override
	public synchronized void deviceMoved(IDevice device)
	{
		this.rememberDevice(device);
		this.recomputeRoutes("host moved");
	}

	@Override
	public synchronized void deviceIPV4AddrChanged(IDevice device)
	{
		this.rememberDevice(device);
		this.recomputeRoutes("host IP changed");
	}

	@Override
	public void deviceVlanChanged(IDevice device)
	{
		// VLANs are outside this assignment's single-subnet topology.
	}

	@Override
	public synchronized void switchAdded(long switchId)
	{
		this.recomputeRoutes("switch added");
	}

	@Override
	public synchronized void switchRemoved(long switchId)
	{
		this.recomputeRoutes("switch removed");
	}

	@Override
	public synchronized void linkDiscoveryUpdate(List<LDUpdate> updates)
	{
		if (updates == null || updates.isEmpty())
		{
			return;
		}
		for (LDUpdate update : updates)
		{
			log.debug("Topology link update " + update.getSrc() + ":"
					+ update.getSrcPort() + " -> " + update.getDst() + ":"
					+ update.getDstPort());
		}
		this.recomputeRoutes("link update");
	}

	@Override
	public void linkDiscoveryUpdate(LDUpdate update)
	{
		if (update != null)
		{
			List<LDUpdate> updates = new ArrayList<LDUpdate>();
			updates.add(update);
			this.linkDiscoveryUpdate(updates);
		}
	}

	@Override
	public void switchActivated(long switchId)
	{
		// The controller role does not change the topology model here.
	}

	@Override
	public void switchChanged(long switchId)
	{
		// Relevant port changes are reported by link discovery.
	}

	@Override
	public void switchPortChanged(long switchId, ImmutablePort port,
			PortChangeType type)
	{
		// Link discovery reports the resulting topology update.
	}

	@Override
	public String getName()
	{
		return MODULE_NAME;
	}

	@Override
	public boolean isCallbackOrderingPrereq(String type, String name)
	{
		return false;
	}

	@Override
	public boolean isCallbackOrderingPostreq(String type, String name)
	{
		return false;
	}

	@Override
	public Collection<Class<? extends IFloodlightService>> getModuleServices()
	{
		Collection<Class<? extends IFloodlightService>> services =
				new ArrayList<Class<? extends IFloodlightService>>();
		services.add(IShortestPathSwitching.class);
		return services;
	}

	@Override
	public Map<Class<? extends IFloodlightService>, IFloodlightService>
			getServiceImpls()
	{
		Map<Class<? extends IFloodlightService>, IFloodlightService> services =
				new HashMap<Class<? extends IFloodlightService>,
						IFloodlightService>();
		services.put(IShortestPathSwitching.class, this);
		return services;
	}

	@Override
	public Collection<Class<? extends IFloodlightService>>
			getModuleDependencies()
	{
		Collection<Class<? extends IFloodlightService>> dependencies =
				new ArrayList<Class<? extends IFloodlightService>>();
		dependencies.add(IFloodlightProviderService.class);
		dependencies.add(ILinkDiscoveryService.class);
		dependencies.add(IDeviceService.class);
		return dependencies;
	}
}
