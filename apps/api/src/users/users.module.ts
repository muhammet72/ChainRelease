import {
  Body,
  Controller,
  Get,
  Inject,
  Injectable,
  Module,
  Patch,
  Req,
  UseGuards,
} from '@nestjs/common';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import { users, type AppDatabase } from '../db';
import { DRIZZLE_DB } from '../database/database.constants';
import { AuthGuard, type AuthenticatedRequest } from '../common/auth.guard';
import { ok } from '../common/envelope';
import { parseWithZod } from '../common/validation';

const updateUserSchema = z.object({
  fullName: z.string().trim().min(2).max(120),
});

@Injectable()
export class UsersService {
  constructor(@Inject(DRIZZLE_DB) private readonly db: AppDatabase) {}

  async getById(userId: string) {
    const [user] = await this.db
      .select({
        id: users.id,
        email: users.email,
        fullName: users.fullName,
        isActive: users.isActive,
        createdAt: users.createdAt,
      })
      .from(users)
      .where(eq(users.id, userId))
      .limit(1);
    return user ?? null;
  }

  async updateProfile(userId: string, rawInput: unknown) {
    const input = parseWithZod(updateUserSchema, rawInput);
    const [updated] = await this.db
      .update(users)
      .set({ fullName: input.fullName, updatedAt: new Date() })
      .where(eq(users.id, userId))
      .returning({
        id: users.id,
        email: users.email,
        fullName: users.fullName,
        isActive: users.isActive,
        updatedAt: users.updatedAt,
      });
    return updated;
  }
}

@Controller('users')
@UseGuards(AuthGuard)
export class UsersController {
  constructor(private readonly usersService: UsersService) {}

  @Get('me')
  async me(@Req() req: AuthenticatedRequest) {
    const user = await this.usersService.getById(req.auth.userId);
    return ok(user);
  }

  @Patch('me')
  async updateMe(@Req() req: AuthenticatedRequest, @Body() body: unknown) {
    const user = await this.usersService.updateProfile(req.auth.userId, body);
    return ok(user);
  }
}

@Module({
  controllers: [UsersController],
  providers: [UsersService],
  exports: [UsersService],
})
export class UsersModule {}
