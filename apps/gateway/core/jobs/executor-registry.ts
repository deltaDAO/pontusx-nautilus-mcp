import { Injectable } from '@nestjs/common'
import type { JobExecutor, JobExecutorRegistry, JobKind } from '../../contracts.js'

/** Job executors by kind, registered by the modules that own them (OceanModule). */
@Injectable()
export class ExecutorRegistryService implements JobExecutorRegistry {
  private readonly executors = new Map<JobKind, JobExecutor>()

  register(executor: JobExecutor): void {
    if (this.executors.has(executor.kind)) throw new Error(`an executor for ${executor.kind} is already registered`)
    this.executors.set(executor.kind, executor)
  }

  get(kind: string): JobExecutor | undefined {
    return this.executors.get(kind as JobKind)
  }
}
