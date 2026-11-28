import { HttpStatus } from '@nestjs/common';
import type { z } from 'zod';
import { AppHttpException } from './envelope';

export function parseWithZod<TSchema extends z.ZodTypeAny>(
  schema: TSchema,
  input: unknown,
): z.output<TSchema> {
  const result = schema.safeParse(input);
  if (!result.success) {
    throw new AppHttpException(
      'VALIDATION_ERROR',
      'Request validation failed',
      HttpStatus.BAD_REQUEST,
      result.error.flatten(),
    );
  }
  return result.data as z.output<TSchema>;
}
