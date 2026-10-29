import { Module } from '@nestjs/common'
import { CoreModule } from './core/core.module.js'
import { GaiaXModule } from './integrations/gaiax/gaiax.module.js'
import { NextcloudModule } from './integrations/nextcloud/nextcloud.module.js'
import { WaltIdModule } from './integrations/waltid/waltid.module.js'
import { OceanModule } from './ocean/ocean.module.js'
import { SecretsModule } from './secrets/secrets.module.js'
import { SignerClientModule } from './signer/signer-client.module.js'

@Module({
  imports: [CoreModule, SignerClientModule, SecretsModule, OceanModule, NextcloudModule, WaltIdModule, GaiaXModule]
})
export class AppModule {}
