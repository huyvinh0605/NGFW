export const zoneLabel = (id: string) => ({ wan: 'Public WAN', lan: 'LAN', dmz: 'DMZ', guest: 'Guest', iot: 'IoT', mgmt: 'Management', management: 'Management' }[id] || id || 'Unassigned / Trunk')
export const zoneGroup = (id: string) => !id ? 'unassigned' : ['wan', 'lan', 'dmz'].includes(id) ? id : 'custom'
export const zoneTone = (id: string) => ({ wan: 'wan', lan: 'lan', dmz: 'dmz', guest: 'guest', iot: 'iot', mgmt: 'management', management: 'management' }[id] || 'custom')

/** Display only: never modify the configured address or infer a zone from it. */
export function addressLabel(address: string, mask: string): string {
  if (!address) return '—'
  if (address.includes('/') || !mask) return address
  const octets = mask.split('.')
  if (octets.length !== 4 || octets.some(x => !/^\d+$/.test(x) || Number(x) > 255)) return `${address} (${mask})`
  const bits = octets.map(x => Number(x).toString(2).padStart(8, '0')).join('')
  if (!/^1*0*$/.test(bits)) return `${address} (${mask})`
  return `${address}/${bits.replace(/0/g, '').length}`
}
