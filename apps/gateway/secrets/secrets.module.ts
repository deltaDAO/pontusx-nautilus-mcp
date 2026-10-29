import { Global, Module } from '@nestjs/common'
import { SECRET_STORE } from '../contracts.js'
import { SecretStoreService } from './secret-store.service.js'

/**
 * `SECRET_STORE`. Global, because the secret page (core), the secret tools and the Ocean
 * workers all use it.
 */
@Global()
@Module({
  providers: [{ provide: SECRET_STORE, useClass: SecretStoreService }],
  exports: [SECRET_STORE]
})
export class SecretsModule {}
