import { Injectable } from '@nestjs/common'
import { ModuleRef } from '@nestjs/core'
import {
  NAUTILUS,
  type NautilusProvider,
  NEXTCLOUD,
  type NextcloudService,
  SECRET_STORE,
  type SecretStore,
  WALTID,
  type WaltIdService
} from '../contracts.js'

/**
 * Services of the feature modules that the core uses at runtime. CoreModule is global and
 * imported by those modules, so it cannot import them back; it looks them up lazily, on
 * first use, from the whole application container instead.
 */
@Injectable()
export class Peers {
  constructor(private readonly moduleRef: ModuleRef) {}

  private find<T>(token: symbol, name: string): T {
    try {
      return this.moduleRef.get<T>(token, { strict: false })
    } catch {
      throw new Error(`${name} is not available (is its module imported by AppModule?)`)
    }
  }

  get secrets(): SecretStore {
    return this.find(SECRET_STORE, 'SECRET_STORE')
  }

  get nautilus(): NautilusProvider {
    return this.find(NAUTILUS, 'NAUTILUS')
  }

  get waltid(): WaltIdService {
    return this.find(WALTID, 'WALTID')
  }

  get nextcloud(): NextcloudService {
    return this.find(NEXTCLOUD, 'NEXTCLOUD')
  }
}
