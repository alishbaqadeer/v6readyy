import React from 'react'
import NetworkMap from '../../components/NetworkMap.jsx'
import { Empty } from '../../components/ui.jsx'
import { NoScan } from './Overview.jsx'

export default function MapTab({ id, scan }) {
  if (!scan) return <NoScan id={id} />
  if (!scan.inventory.devices.length) return <Empty title="No devices in this scan" />
  return <div className="card"><NetworkMap key={scan.id} inventory={scan.inventory} results={scan.results} /></div>
}
