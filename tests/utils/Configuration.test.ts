/**
 * @file Tests for Configuration
 * @description Verifies configuration loading, section building, and deprecated key handling
 *
 * Covers:
 * - getConfigurationData — returns parsed configuration
 * - getConfigurationSection — returns cached section with defaults
 * - getStationTemplateUrls — returns template URLs
 * - getSupervisionUrls — returns supervision URLs
 * - getSupervisionUrlDistribution — returns distribution strategy
 * - workerPoolInUse / workerDynamicPoolInUse — pool type checks
 */

// First import by contract: project modules capture asset paths at module
// load, so the bootstrap must set EVSE_ASSETS_DIR before any of them loads.
import '../stubs/testEnvBootstrap.mjs'
import assert from 'node:assert/strict'
import { env } from 'node:process'
import { afterEach, describe, it } from 'node:test'

import type {
  ConfigurationData,
  LogConfiguration,
  StorageConfiguration,
  UIServerConfiguration,
  WorkerConfiguration,
} from '../../src/types/index.js'

import {
  ApplicationProtocol,
  ApplicationProtocolVersion,
  ConfigurationSection,
  StorageType,
  SupervisionUrlDistribution,
} from '../../src/types/index.js'
import { CURRENT_CONFIGURATION_SCHEMA_VERSION } from '../../src/utils/index.js'
import { Configuration } from '../../src/utils/index.js'
import { WorkerProcessType } from '../../src/worker/index.js'
import { standardCleanup } from '../helpers/TestLifecycleHelpers.js'

/**
 * Get a reference to the private configurationData for injection.
 * @returns The internal configurationData holder
 */
function getConfigurationInternals (): {
  configurationData: ConfigurationData | undefined
} {
  return Configuration as unknown as {
    configurationData: ConfigurationData | undefined
  }
}

/**
 * Reset the Configuration section cache to force rebuilding sections.
 * Useful when testing with injected configurationData.
 */
function resetSectionCache (): void {
  const configClass = Configuration as unknown as {
    configurationSectionCache: Map<string, unknown>
  }
  configClass.configurationSectionCache.clear()
}

await describe('Configuration', async () => {
  afterEach(() => {
    standardCleanup()
  })

  await it('should return configuration data', () => {
    const data = Configuration.getConfigurationData()
    assert.notStrictEqual(data, undefined)
    assert.ok(Array.isArray(data?.stationTemplateUrls))
  })

  await it('should return the same data on subsequent calls', () => {
    const first = Configuration.getConfigurationData()
    const second = Configuration.getConfigurationData()
    assert.strictEqual(first, second)
  })

  await it('should return log configuration with defaults', () => {
    const log = Configuration.getConfigurationSection<LogConfiguration>(ConfigurationSection.log)
    assert.notStrictEqual(log, undefined)
    assert.strictEqual(typeof log.enabled, 'boolean')
    assert.strictEqual(typeof log.file, 'string')
    assert.strictEqual(typeof log.level, 'string')
    assert.strictEqual(typeof log.format, 'string')
  })

  await it('should include default log values', () => {
    const log = Configuration.getConfigurationSection<LogConfiguration>(ConfigurationSection.log)
    assert.strictEqual(log.level, 'info')
    assert.strictEqual(log.format, 'simple')
    assert.strictEqual(log.rotate, true)
    assert.strictEqual(log.enabled, true)
  })

  await it('should return worker configuration with defaults', () => {
    const worker = Configuration.getConfigurationSection<WorkerConfiguration>(
      ConfigurationSection.worker
    )
    assert.notStrictEqual(worker, undefined)
    assert.strictEqual(worker.processType, WorkerProcessType.workerSet)
    assert.strictEqual(worker.startDelay, 500)
    assert.strictEqual(typeof worker.poolMinSize, 'number')
    assert.strictEqual(typeof worker.poolMaxSize, 'number')
    assert.strictEqual(worker.elementsPerWorker, 'auto')
  })

  await it('should include default worker process type', () => {
    const worker = Configuration.getConfigurationSection<WorkerConfiguration>(
      ConfigurationSection.worker
    )
    assert.strictEqual(worker.processType, WorkerProcessType.workerSet)
  })

  await it('should return UI server configuration with defaults', () => {
    const uiServer = Configuration.getConfigurationSection<UIServerConfiguration>(
      ConfigurationSection.uiServer
    )
    assert.notStrictEqual(uiServer, undefined)
    assert.strictEqual(uiServer.enabled, false)
    assert.strictEqual(uiServer.type, ApplicationProtocol.WS)
    assert.strictEqual(uiServer.version, ApplicationProtocolVersion.VERSION_11)
    assert.notStrictEqual(uiServer.options, undefined)
    assert.strictEqual(typeof uiServer.options?.host, 'string')
    assert.strictEqual(typeof uiServer.options?.port, 'number')
    const accessPolicy = uiServer.accessPolicy
    assert.notStrictEqual(accessPolicy, undefined)
    if (accessPolicy == null) {
      assert.fail('Expected UI server access policy defaults')
    }
    assert.strictEqual(accessPolicy.requireTlsForNonLoopback, true)
    assert.strictEqual(accessPolicy.allowLoopbackProxy, false)
    assert.deepStrictEqual(accessPolicy.trustedProxies, [])
  })

  await it('should let UI_SERVER_* environment variables replace access policy lists', () => {
    const internals = getConfigurationInternals()
    const originalData = internals.configurationData
    const variables = [
      'UI_SERVER_ALLOWED_HOSTS',
      'UI_SERVER_ALLOWED_ORIGINS',
      'UI_SERVER_TRUSTED_PROXIES',
    ] as const
    const originalEnvironment = variables.map(name => env[name])
    internals.configurationData = {
      $schemaVersion: CURRENT_CONFIGURATION_SCHEMA_VERSION,
      stationTemplateUrls: [],
      uiServer: {
        accessPolicy: {
          allowedHosts: ['file.example.com'],
          allowedOrigins: ['https://file.example.com'],
          trustedProxies: ['198.51.100.10'],
        },
      },
    }
    env.UI_SERVER_TRUSTED_PROXIES = ' 192.0.2.0/24 , 2001:db8::/32 '
    env.UI_SERVER_ALLOWED_HOSTS = 'gateway.example.com'
    env.UI_SERVER_ALLOWED_ORIGINS = ''
    resetSectionCache()

    try {
      const accessPolicy = Configuration.getConfigurationSection<UIServerConfiguration>(
        ConfigurationSection.uiServer
      ).accessPolicy
      assert.deepStrictEqual(accessPolicy?.trustedProxies, ['192.0.2.0/24', '2001:db8::/32'])
      assert.deepStrictEqual(accessPolicy.allowedHosts, ['gateway.example.com'])
      assert.deepStrictEqual(accessPolicy.allowedOrigins, ['https://file.example.com'])
      assert.strictEqual(accessPolicy.requireTlsForNonLoopback, true)
    } finally {
      variables.forEach((name, index) => {
        const value = originalEnvironment[index]
        if (value == null) {
          // eslint-disable-next-line @typescript-eslint/no-dynamic-delete
          delete env[name]
        } else {
          env[name] = value
        }
      })
      internals.configurationData = originalData
      resetSectionCache()
    }
  })

  await it('should let UI_SERVER_TRUSTED_PROXY_HOPS replace the access policy hop count', () => {
    const internals = getConfigurationInternals()
    const originalData = internals.configurationData
    const originalValue = env.UI_SERVER_TRUSTED_PROXY_HOPS
    internals.configurationData = {
      $schemaVersion: CURRENT_CONFIGURATION_SCHEMA_VERSION,
      stationTemplateUrls: [],
      uiServer: {
        accessPolicy: {
          trustedProxies: ['198.51.100.10'],
          trustedProxyHops: 1,
        },
      },
    }
    env.UI_SERVER_TRUSTED_PROXY_HOPS = '2'
    resetSectionCache()

    try {
      const accessPolicy = Configuration.getConfigurationSection<UIServerConfiguration>(
        ConfigurationSection.uiServer
      ).accessPolicy
      assert.strictEqual(accessPolicy?.trustedProxyHops, 2)
      assert.deepStrictEqual(accessPolicy.trustedProxies, ['198.51.100.10'])
    } finally {
      if (originalValue == null) {
        delete env.UI_SERVER_TRUSTED_PROXY_HOPS
      } else {
        env.UI_SERVER_TRUSTED_PROXY_HOPS = originalValue
      }
      internals.configurationData = originalData
      resetSectionCache()
    }
  })

  await it('should exit when UI_SERVER_TRUSTED_PROXY_HOPS is invalid', t => {
    const internals = getConfigurationInternals()
    const originalData = internals.configurationData
    const originalValue = env.UI_SERVER_TRUSTED_PROXY_HOPS
    const exitSignal = new Error('process.exit called')
    const exitMock = t.mock.method(process, 'exit', () => {
      throw exitSignal
    })
    const consoleErrorMock = t.mock.method(console, 'error', () => undefined)
    internals.configurationData = {
      $schemaVersion: CURRENT_CONFIGURATION_SCHEMA_VERSION,
      stationTemplateUrls: [],
      uiServer: {
        accessPolicy: {
          trustedProxies: ['198.51.100.10'],
        },
      },
    }
    env.UI_SERVER_TRUSTED_PROXY_HOPS = 'two'
    resetSectionCache()

    try {
      assert.throws(
        () =>
          Configuration.getConfigurationSection<UIServerConfiguration>(
            ConfigurationSection.uiServer
          ),
        exitSignal
      )
      assert.strictEqual(exitMock.mock.callCount(), 1)
      assert.deepStrictEqual(exitMock.mock.calls[0].arguments, [1])
      assert.match(
        String(consoleErrorMock.mock.calls[0].arguments[0]),
        /UI_SERVER_TRUSTED_PROXY_HOPS 'two'/
      )
    } finally {
      if (originalValue == null) {
        delete env.UI_SERVER_TRUSTED_PROXY_HOPS
      } else {
        env.UI_SERVER_TRUSTED_PROXY_HOPS = originalValue
      }
      internals.configurationData = originalData
      resetSectionCache()
    }
  })

  await it('should return performance storage configuration', () => {
    const storage = Configuration.getConfigurationSection<StorageConfiguration>(
      ConfigurationSection.performanceStorage
    )
    assert.notStrictEqual(storage, undefined)
    assert.strictEqual(storage.enabled, true)
    assert.strictEqual(storage.type, StorageType.NONE)
  })

  await it('should return station template URLs', () => {
    const urls = Configuration.getStationTemplateUrls()
    assert.notStrictEqual(urls, undefined)
    assert.ok(Array.isArray(urls))
  })

  await it('should return supervision URL distribution', () => {
    const distribution = Configuration.getSupervisionUrlDistribution()
    assert.notStrictEqual(distribution, undefined)
    assert.strictEqual(
      distribution != null && Object.values(SupervisionUrlDistribution).includes(distribution),
      true
    )
  })

  await it('should default to ROUND_ROBIN when not configured', () => {
    const internals = getConfigurationInternals()
    const originalData = internals.configurationData
    internals.configurationData = {
      $schemaVersion: CURRENT_CONFIGURATION_SCHEMA_VERSION,
      stationTemplateUrls: [],
    }

    try {
      const distribution = Configuration.getSupervisionUrlDistribution()
      assert.strictEqual(distribution, SupervisionUrlDistribution.ROUND_ROBIN)
    } finally {
      internals.configurationData = originalData
      resetSectionCache()
    }
  })

  await it('should return false for workerPoolInUse with default workerSet config', () => {
    assert.strictEqual(Configuration.workerPoolInUse(), false)
  })

  await it('should return false for workerDynamicPoolInUse with default workerSet config', () => {
    assert.strictEqual(Configuration.workerDynamicPoolInUse(), false)
  })

  await it('should return supervision URLs from configuration', () => {
    const urls = Configuration.getSupervisionUrls()
    assert.ok(urls == null || typeof urls === 'string' || Array.isArray(urls))
  })

  await it('should throw for unknown configuration section', () => {
    assert.throws(() => {
      Configuration.getConfigurationSection('unknown' as unknown as ConfigurationSection)
    }, Error)
  })
})
