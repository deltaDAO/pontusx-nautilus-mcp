import { Inject, Module, type OnModuleInit } from '@nestjs/common'
import { EXECUTORS, type JobExecutorRegistry, NAUTILUS, TOOLS, type ToolRegistry } from '../contracts.js'
import { GaiaXModule } from '../integrations/gaiax/gaiax.module.js'
import { NextcloudModule } from '../integrations/nextcloud/nextcloud.module.js'
import { WaltIdModule } from '../integrations/waltid/waltid.module.js'
import { NautilusService } from './nautilus.provider.js'
import { OceanExecutors } from './ocean.executors.js'
import { OceanTools } from './ocean.tools.js'

/**
 * `NAUTILUS`, the Ocean tools and their job executors. Needs the global CoreModule,
 * SignerClientModule (WALLET_SIGNER) and SecretsModule (SECRET_STORE).
 */
@Module({
  imports: [NextcloudModule, WaltIdModule, GaiaXModule],
  providers: [{ provide: NAUTILUS, useClass: NautilusService }, OceanTools, OceanExecutors],
  exports: [NAUTILUS]
})
export class OceanModule implements OnModuleInit {
  constructor(
    @Inject(TOOLS) private readonly tools: ToolRegistry,
    @Inject(EXECUTORS) private readonly executors: JobExecutorRegistry,
    @Inject(OceanTools) private readonly oceanTools: OceanTools,
    @Inject(OceanExecutors) private readonly oceanExecutors: OceanExecutors
  ) {}

  onModuleInit(): void {
    for (const tool of this.oceanTools.definitions()) this.tools.register(tool)
    for (const executor of this.oceanExecutors.executors()) this.executors.register(executor)
  }
}
