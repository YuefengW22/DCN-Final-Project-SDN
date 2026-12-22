package edu.wisc.cs.sdn.apps.sps;

import net.floodlightcontroller.core.module.IFloodlightService;

/** Service exported by the shortest-path application for pipeline users. */
public interface IShortestPathSwitching extends IFloodlightService
{
	/** Returns the OpenFlow table used for destination-MAC route rules. */
	byte getTable();
}
