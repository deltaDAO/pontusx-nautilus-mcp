import { Body, Controller, Get, HttpCode, Inject, NotFoundException, Param, Post, Query, Req, UseGuards } from '@nestjs/common'
import { chainIdQuery, parseInput, RequestValidationError, sendTransactionBody, signMessageBody, txHashParam } from './dto.js'
import { type SignerRequest, SignerAuthGuard } from './http.js'
import type { CallContext, SigningService } from './signing.service.js'
import { type AvailableNetwork, NETWORKS, SIGNING_SERVICE, WALLET_ID } from './tokens.js'

@Controller()
export class HealthController {
  @Get('health')
  health() {
    return { status: 'ok', service: 'nautilus-signer' }
  }
}

/** The signer-server compatible `/api/v1` API, for the one configured wallet. */
@Controller()
@UseGuards(SignerAuthGuard)
export class SignerController {
  constructor(
    @Inject(SIGNING_SERVICE) private readonly signer: SigningService,
    @Inject(NETWORKS) private readonly networks: AvailableNetwork[]
  ) {}

  private context(req: SignerRequest): CallContext {
    if (!req.callContext) throw new Error('auth guard did not run')
    return req.callContext
  }

  private checkChain(chainId: number) {
    if (chainId !== this.signer.chainId)
      throw new RequestValidationError(`chainId: this signer serves chain ${this.signer.chainId} only`)
  }

  @Get('address')
  address() {
    return { walletId: WALLET_ID, address: this.signer.address }
  }

  @Get('available-networks')
  availableNetworks() {
    return { networks: this.networks }
  }

  @Post('sign-message')
  @HttpCode(200)
  async signMessage(@Body() body: unknown, @Req() req: SignerRequest) {
    const input = parseInput(signMessageBody, body)
    const signature = await this.signer.signMessage(input, this.context(req))
    return { signature, walletId: WALLET_ID, address: this.signer.address }
  }

  @Post('send-transaction')
  async sendTransaction(@Body() body: unknown, @Req() req: SignerRequest) {
    const input = parseInput(sendTransactionBody, body)
    this.checkChain(input.chainId)
    const result = await this.signer.sendTransaction(input, this.context(req))
    return { ...result, status: result.status ?? null }
  }

  @Get('transaction/:hash')
  async transaction(@Param('hash') hash: string, @Query() query: unknown) {
    const { chainId } = parseInput(chainIdQuery, query)
    this.checkChain(chainId)
    const tx = await this.signer.getTransaction(parseInput(txHashParam, hash))
    if (!tx) throw new NotFoundException('transaction not found')
    return tx
  }

  @Get('nonce')
  async nonce(@Query() query: unknown) {
    const { chainId } = parseInput(chainIdQuery, query)
    this.checkChain(chainId)
    return { nonce: await this.signer.getNonce() }
  }

  /** Today's (UTC) counters against the policy caps, for `doctor` and operators. */
  @Get('spend')
  spend() {
    return { walletId: WALLET_ID, address: this.signer.address, ...this.signer.spendToday() }
  }
}
