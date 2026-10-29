import { Module } from '@nestjs/common'
import { NEXTCLOUD } from '../../contracts.js'
import { NextcloudClient } from './nextcloud.service.js'
import { NextcloudTools } from './nextcloud.tools.js'

/**
 * Nextcloud through the `ocean-publisher` service account: the publish folder (browse,
 * hash, password-protected shares) and the per-user inbox. Needs GATEWAY_CONFIG,
 * SECRET_REGISTRY and TOOLS from the global CoreModule.
 */
@Module({
  providers: [{ provide: NEXTCLOUD, useClass: NextcloudClient }, NextcloudTools],
  exports: [NEXTCLOUD]
})
export class NextcloudModule {}
