/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import { lookup } from 'node:dns/promises'
import net from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIPv4 (address: string): boolean {
  const parts = address.split('.').map(Number)
  if (parts.length !== 4 || parts.some(p => isNaN(p) || p < 0 || p > 255)) {
    return true
  }
  const [p0, p1, p2, p3] = parts

  if (p0 === 127) return true
  if (p0 === 10) return true
  if (p0 === 172 && p1 >= 16 && p1 <= 31) return true
  if (p0 === 192 && p1 === 168) return true
  if (p0 === 169 && p1 === 254) return true
  if (p0 === 0) return true
  if (p0 === 100 && p1 >= 64 && p1 <= 127) return true
  if (p0 === 192 && p1 === 0 && p2 === 0) return true
  if (p0 === 192 && p1 === 0 && p2 === 2) return true
  if (p0 === 192 && p1 === 88 && p2 === 99) return true
  if (p0 === 198 && (p1 === 18 || p1 === 19)) return true
  if (p0 === 198 && p1 === 51 && p2 === 100) return true
  if (p0 === 203 && p1 === 0 && p2 === 113) return true
  if (p0 >= 224 && p0 <= 239) return true
  if (p0 >= 240) return true
  if (p0 === 255 && p1 === 255 && p2 === 255 && p3 === 255) return true

  return false
}

function parseIPv6 (ip: string): number[] | null {
  let cleanIp = ip.trim().toLowerCase()
  if (cleanIp.startsWith('[') && cleanIp.endsWith(']')) {
    cleanIp = cleanIp.slice(1, -1)
  }

  const ipv4MappedRegex = /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/
  const match = cleanIp.match(ipv4MappedRegex)
  if (match) {
    const ipv4Str = match[1]
    const ipv4Parts = ipv4Str.split('.').map(Number)
    const high16 = (ipv4Parts[0] << 8) | ipv4Parts[1]
    const low16 = (ipv4Parts[2] << 8) | ipv4Parts[3]
    return [0, 0, 0, 0, 0, 0xffff, high16, low16]
  }

  const parts = cleanIp.split('::')
  if (parts.length > 2) return null

  const left = parts[0] ? parts[0].split(':') : []
  const right = parts[1] ? parts[1].split(':') : []

  const middleLen = 8 - (left.length + right.length)
  if (middleLen < 0) return null

  const middle = new Array(middleLen).fill('0')
  const fullHexBlocks = [...left, ...middle, ...right]

  if (fullHexBlocks.length !== 8) return null

  const blocks = fullHexBlocks.map(block => {
    const val = parseInt(block, 16)
    if (isNaN(val) || val < 0 || val > 0xffff) return -1
    return val
  })

  if (blocks.includes(-1)) return null
  return blocks
}

function isPrivateAddress (address: string): boolean {
  if (net.isIPv4(address)) {
    return isPrivateIPv4(address)
  }

  if (net.isIPv6(address)) {
    const blocks = parseIPv6(address)
    if (blocks === null) return true

    const isLoopback = blocks.every((b, i) => i === 7 ? b === 1 : b === 0)
    if (isLoopback) return true

    const isUnspecified = blocks.every(b => b === 0)
    if (isUnspecified) return true

    if ((blocks[0] & 0xffc0) === 0xfe80) return true
    if ((blocks[0] & 0xff00) === 0xff00) return true
    if ((blocks[0] & 0xfe00) === 0xfc00) return true

    const isIPv4Mapped = blocks[0] === 0 && blocks[1] === 0 && blocks[2] === 0 && blocks[3] === 0 && blocks[4] === 0 && blocks[5] === 0xffff
    if (isIPv4Mapped) {
      const ip40 = blocks[6] >> 8
      const ip41 = blocks[6] & 0xff
      const ip42 = blocks[7] >> 8
      const ip43 = blocks[7] & 0xff
      return isPrivateIPv4([ip40, ip41, ip42, ip43].map(String).join('.'))
    }
  }

  return true
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (typeof req.body.imageUrl === 'string') {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        try {
          const parsedUrl = new URL(url)
          if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
            throw new Error('Only HTTP and HTTPS protocols are allowed')
          }
          const hostname = parsedUrl.hostname
          const ipAddresses = await lookup(hostname, { all: true })
          for (const ip of ipAddresses) {
            if (isPrivateAddress(ip.address)) {
              throw new Error('Access to private or local network is forbidden')
            }
          }

          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
