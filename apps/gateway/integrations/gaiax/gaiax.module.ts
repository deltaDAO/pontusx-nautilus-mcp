import { Module } from '@nestjs/common'
import { GAIAX } from '../../contracts.js'
import { WaltIdModule } from '../waltid/waltid.module.js'
import { GaiaXIntegration } from './gaiax.service.js'
import { GaiaXTools } from './gaiax.tools.js'

/** The Gaia-X publish preset and participant self-check, on top of the walt.id wallet. */
@Module({
  imports: [WaltIdModule],
  providers: [{ provide: GAIAX, useClass: GaiaXIntegration }, GaiaXTools],
  exports: [GAIAX]
})
export class GaiaXModule {}
