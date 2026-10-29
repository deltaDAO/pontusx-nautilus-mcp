import { Inject, Injectable, type OnModuleInit } from '@nestjs/common'
import { z } from 'zod'
import { GATEWAY_CONFIG, type GatewayConfig, NEXTCLOUD, type NextcloudService, TOOLS, type ToolRegistry } from '../../contracts.js'

const browseInput = z.object({
  path: z
    .string()
    .max(1024)
    .optional()
    .describe('Folder to list, relative to the publish folder. Omit for the top level.')
})

/** Registers `nextcloud_browse`: metadata of the publish folder, never file contents. */
@Injectable()
export class NextcloudTools implements OnModuleInit {
  constructor(
    @Inject(TOOLS) private readonly tools: ToolRegistry,
    @Inject(NEXTCLOUD) private readonly nextcloud: NextcloudService,
    @Inject(GATEWAY_CONFIG) private readonly config: GatewayConfig
  ) {}

  onModuleInit(): void {
    this.tools.register({
      name: 'nextcloud_browse',
      title: 'Browse the Nextcloud publish folder',
      description:
        `Lists files and folders in the Nextcloud folder "${this.config.NEXTCLOUD_PUBLISH_FOLDER}", the only place assets ` +
        'can be published from. Returns metadata only (name, type, size, content type, modified, file id), never file ' +
        'contents. Paths are relative to that folder; use a returned path with publish_asset.',
      role: 'ocean:read',
      annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
      input: browseInput,
      handler: async (input) => {
        const entries = await this.nextcloud.listPublishFolder(input.path)
        return {
          kind: 'result',
          data: {
            folder: this.config.NEXTCLOUD_PUBLISH_FOLDER,
            path: input.path ?? '',
            entries
          }
        }
      }
    })
  }
}
