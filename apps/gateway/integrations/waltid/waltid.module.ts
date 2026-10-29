import { Module } from '@nestjs/common'
import { WALTID } from '../../contracts.js'
import { WaltIdIntegration } from './waltid.service.js'
import { WaltIdTools } from './waltid.tools.js'

/**
 * The organisation's walt.id wallet (web3 login with the shared wallet). Needs
 * GATEWAY_CONFIG, AUDIT, SECRET_REGISTRY and TOOLS from the global CoreModule and
 * WALLET_SIGNER from the global SignerClientModule.
 */
@Module({
  providers: [{ provide: WALTID, useClass: WaltIdIntegration }, WaltIdTools],
  exports: [WALTID]
})
export class WaltIdModule {}
