import ipaddr from 'ipaddr.js'
import { domainToUnicode } from 'node:url'
import { parse as suffix } from 'tldts'
import type { Query } from './format.ts'

// Only canonical values eligible for comparison enter the public feed index.
type Indicator = Query & { local?: string }
const documentation = 'Documentation only'
const secret = 'Excluded'
const addressError = 'Invalid address'
const domainError = 'Invalid domain'
const invisible = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u
export function isSecret(input: string): boolean {
  return (
    /\b(?:authorization|cookie|set-cookie|(?:access|refresh|id|auth|api|session)[_-]?(?:token|key|id)|passwd|password|passphrase|token|secret|signature|x-amz-signature|x-goog-signature|sig|session|jwt|otp|client_secret|private_key)["']?\s*[:=]/i.test(
      input,
    ) ||
    /-----BEGIN [\w ]*PRIVATE KEY-----|\bbearer\s+[a-z0-9._~+/-]+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\b(?:github_pat_|gh[pousr]_|sk[-_]|xox[baprs]-)[a-z0-9_-]{12,}|\beyJ[\w-]{4,}\.[\w-]+\.[\w-]+/i.test(
      input,
    ) ||
    /(?:https?|hxxps?)(?::|\[:\])\/\/[^/?#@\s]*@/i.test(input)
  )
}

type Address = ipaddr.IPv4 | ipaddr.IPv6

function readAddress(input: string): Address {
  const candidate = input.replace(/^\[([:\da-f.]+)\]$/i, '$1')
  if (candidate.length > 45 || /[^:\da-f.]/i.test(candidate)) throw new Error(addressError)
  const tail = candidate.slice(candidate.lastIndexOf(':') + 1)
  if ((candidate.includes('.') || !candidate.includes(':')) && !ipaddr.IPv4.isValidFourPartDecimal(tail)) {
    throw new Error(addressError)
  }
  if (!ipaddr.isValid(candidate)) throw new Error(addressError)
  return ipaddr.parse(candidate)
}

function canonical(address: Address): string {
  return address instanceof ipaddr.IPv6 ? address.toRFC5952String() : address.toString()
}

function addressReason(address: Address): string | undefined {
  if (address instanceof ipaddr.IPv4) {
    if (/^(192\.0\.2|198\.51\.100|203\.0\.113)\./.test(address.toString())) return documentation
  } else {
    const [first, second] = address.parts
    if ((first === 0x2001 && second === 0xdb8) || (first === 0x3fff && second < 0x1000)) return documentation
    if ((first === 0x2001 && second < 0x200) || first === 0x2002) return 'Special-purpose IPv6 address'
    if (address.range() === 'unicast' && (first & 0xe000) !== 0x2000)
      return 'Outside global IPv6 unicast space'
  }
  switch (address.range()) {
    case 'unicast':
      return
    case 'uniqueLocal':
    case 'private':
      return 'Private address'
    case 'loopback':
      return 'Loopback address'
    case 'linkLocal':
      return 'Link-local address'
    case 'multicast':
      return 'Multicast address'
    case 'carrierGradeNat':
      return 'Shared address space'
    case 'ipv4Mapped':
      return 'IPv4-mapped IPv6 address'
    default:
      return 'Special-purpose address'
  }
}

function domainInfo(input: string): Indicator {
  if (!input || input.length > 1024 || /[\s/?#@:％%\\[\]]/.test(input) || invisible.test(input)) {
    throw new Error(domainError)
  }
  let host: string
  try {
    host = new URL(`https://${input}`).hostname.replace(/\.$/, '')
  } catch {
    throw new Error(domainError)
  }
  const labels = host.split('.')
  if (
    host.length > 253 ||
    /^[\d.]+$/.test(host) ||
    labels.some((label) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  ) {
    throw new Error(domainError)
  }
  const info = suffix(host, { allowPrivateDomains: true, extractHostname: false })
  const domain = info.domain ?? undefined
  let local: string | undefined
  if (/(^|\.)(?:example(?:\.com|\.org|\.net)?|test|invalid)$/.test(host)) local = documentation
  else if (
    !domain ||
    !(info.isIcann || info.isPrivate) ||
    /(^|\.)(localhost|local|internal|onion|arpa|alt|home|lan|corp)$/.test(host)
  ) {
    local = 'Internal, special-use or unrecognized host name'
  }
  if (
    isSecret(host) ||
    labels.some((label) => !label.startsWith('xn--') && label.length >= 32 && /\d/.test(label))
  ) {
    local = secret
  }
  const unicode = domainToUnicode(host)
  if (!unicode || invisible.test(unicode)) throw new Error(domainError)
  return { kind: 'domain', value: host, host, domain, local }
}
function sensitiveURL(url: URL, original: string): boolean {
  if (url.username || url.password || isSecret(original)) return true
  let text = url.pathname + url.search + url.hash
  for (let layer = 0; layer < 3; layer++) {
    if (
      isSecret(text) ||
      invisible.test(text) ||
      text.includes('@') ||
      /(?:^|[/?#&;=])(?:reset[-_]?password|password[-_]?reset|reset|recovery|oauth2?|auth|magic[-_]?link|verify|invite|activate|unsubscribe|confirm|sso|signin|sign-in|session|login[-_]?(?:link|token)|signed|token|secret|code|key|email|state|samlresponse|assertion|sid|x-amz-[\w-]+|x-goog-[\w-]+)(?=$|[/?#&;=])/i.test(
        text,
      ) ||
      /[a-z0-9+_-]{32,}/i.test(text)
    )
      return true
    if (!text.includes('%')) break
    try {
      text = decodeURIComponent(text)
    } catch {
      return true
    }
  }
  return text.includes('%')
}

function ip(input: string): Indicator {
  const address = readAddress(input)
  return { kind: 'ip', value: canonical(address), local: addressReason(address) }
}

export function parse(input: string, kind: string): Indicator {
  const value = input.trim()
  const dot = /\[\.\]|\(\.\)/g
  if (kind === 'ip') return ip(value.replace(dot, '.'))
  if (kind === 'domain') return domainInfo(value.replace(dot, '.'))
  if (kind === 'cve' && /^CVE-(?:1999|[2-9]\d{3})-\d{4,19}$/i.test(value))
    return { kind, value: value.toUpperCase() }
  if (kind === 'certificate' && /^[a-f\d]{40}$/i.test(value)) return { kind, value: value.toLowerCase() }
  if (kind === 'hash' && /^(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{64})$/i.test(value))
    return { kind, value: value.toLowerCase() }
  if (kind === 'url') {
    const restored = value
      .replace(
        /^(https?|hxxps?)(?::|\[:\])\/\//i,
        (_, scheme: string) => scheme.toLowerCase().replace('xx', 'tt') + '://',
      )
      .replace(/^https?:\/\/[^/?#]*/i, (authority) => authority.replace(dot, '.'))
    if (!/^https?:\/\/[^/?#]/i.test(restored) || restored.includes('\\') || invisible.test(restored))
      throw Error('Invalid URL')
    const url = new URL(restored)
    const hostname = url.hostname.replace(/^\[|\]$/g, '')
    const target = /^[\d.]+$/.test(hostname) || hostname.includes(':') ? ip(hostname) : domainInfo(hostname)
    return {
      kind,
      value: url.href,
      host: target.value,
      domain: target.domain,
      local: sensitiveURL(url, restored) ? secret : target.local,
    }
  }
  throw Error('Unsupported indicator')
}
