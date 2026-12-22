# DCN Final Project: SDN Routing and Load Balancing

A Floodlight controller project for shortest-path forwarding and distributed TCP load balancing in Mininet.

## Features

- Dijkstra routing with unit link weights, destination MAC forwarding, and route recomputation after topology changes.
- A spanning tree for loop-free broadcast forwarding.
- Round-robin selection for new TCP connections to virtual IPs, with bidirectional IP and MAC rewriting.
- Virtual IP ARP replies, connection rules with a 20-second idle timeout, and TCP resets for unmatched non-SYN traffic.

## Build and run

The course VM supplies Mininet, Open vSwitch, Java, Ant, and the compatible Floodlight source. Place this project beside `floodlight-plus`, or set `floodlight.dir` in `build.xml` to its location. Apply `floodlight.patch` to the Floodlight module configuration and use the supplied Mininet adjustments as needed.

```sh
ant clean
ant
java -jar FloodlightWithApps.jar -cf loadbalancer.prop
```

In another VM terminal, start Mininet:

```sh
sudo python2 ./run_mininet.py assign1
```

Use `pingall` for connectivity and `h1 curl -s 10.0.100.1` twice to observe backend selection. Use `l3routing.prop` to run routing alone with topologies such as `triangle`, `someloops`, and `mesh,5`.

## Validation

The course VM build completed successfully. The clean `someloops` run received 12 of 12 pings. The `assign1` run received 90 of 90 pings, and successive requests selected h2 then h3 for one virtual IP and h4 then h6 for the other. Initial mesh and link restoration checks showed transient packet loss before subsequent clean checks. No throughput or latency benchmark was run.

Screenshots from the VM:

- [Build](docs/evidence/gui-final-ant-build.png)
- [Looped topology](docs/evidence/gui-someloops-pingall.png)
- [Broadcast flow rules](docs/evidence/gui-broadcast-tree-flows.png)
- [Round-robin selection](docs/evidence/gui-loadbalancer-roundrobin-detail.png)

## Scope and attribution

ECMP and backend health checks are not implemented. See [vulnerabilities](docs/vulnerabilities.txt) for limitations and possible mitigations.

The course starter project supplied the utility classes in `src/edu/wisc/cs/sdn/apps/util`, the load balancer scaffolding, build and configuration files, and Mininet scripts. These files were retained or modified for this project. The course materials acknowledge software from the University of Wisconsin and Brown University. Floodlight, Open vSwitch, and Mininet are external dependencies.
