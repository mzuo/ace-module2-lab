/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function validateOrderLinesData (code: string): void {
  if (typeof code !== 'string') {
    throw new Error('Invalid orderLinesData type')
  }

  // 1. Block backslashes to prevent Unicode/Hex escape sequences
  if (code.includes('\\')) {
    throw new Error('Unsafe character detected: backslash')
  }

  // 2. Block backticks to prevent template literals
  if (code.includes('`')) {
    throw new Error('Unsafe character detected: backtick')
  }

  // 3. Block bracket notation entirely
  if (code.includes('[') || code.includes(']')) {
    throw new Error('Unsafe character detected: brackets')
  }

  // 4. Block dot-notation property access (e.g. obj.prop, obj._prop, obj.$prop)
  if (/\.[a-zA-Z_$]/.test(code)) {
    throw new Error('Unsafe property access detected')
  }

  // 5. Block forbidden keywords (case-insensitive substring check)
  const forbiddenKeywords = [
    'constructor',
    '__proto__',
    'prototype',
    'process',
    'require',
    'global',
    'globalthis',
    'window',
    'document',
    'function',
    'eval',
    'exec',
    'spawn',
    'child_process',
    'fromcharcode',
    'fromcodepoint',
    'atob',
    'btoa',
    'buffer',
    'reflect',
    'proxy',
    'object',
    'this',
    'arguments',
    'callee',
    'caller',
    'import',
    'export',
    'define',
    'module',
    'exports',
    'symbol',
    'promise',
    'generator',
    'asyncfunction',
    'concat',
    'join',
    'replace',
    'slice',
    'substr',
    'substring',
    'split',
    'reduce',
    'reduceright',
    'with'
  ]

  const lowerCode = code.toLowerCase()
  for (const keyword of forbiddenKeywords) {
    if (lowerCode.includes(keyword)) {
      throw new Error(`Unsafe keyword detected: ${keyword}`)
    }
  }
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      try {
        validateOrderLinesData(orderLinesData)
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
