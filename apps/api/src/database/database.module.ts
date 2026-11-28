import { Global, Inject, Module, OnModuleDestroy } from '@nestjs/common';
import { getEnv } from '@chainrelease/config';
import {
  createDatabaseConnection,
  runMigrationsAndSeeds,
  type DatabaseConnection,
} from '../db';
import { DB_CONNECTION, DRIZZLE_DB } from './database.constants';

@Global()
@Module({
  providers: [
    {
      provide: DB_CONNECTION,
      useFactory: async (): Promise<DatabaseConnection> => {
        const env = getEnv();
        const conn = await createDatabaseConnection(env.DATABASE_URL);
        await runMigrationsAndSeeds(conn);
        return conn;
      },
    },
    {
      provide: DRIZZLE_DB,
      inject: [DB_CONNECTION],
      useFactory: (conn: DatabaseConnection) => conn.db,
    },
  ],
  exports: [DB_CONNECTION, DRIZZLE_DB],
})
export class DatabaseModule implements OnModuleDestroy {
  constructor(@Inject(DB_CONNECTION) private readonly conn: DatabaseConnection) {}

  async onModuleDestroy(): Promise<void> {
    await this.conn.close();
  }
}
