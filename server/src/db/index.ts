/**
 * Database Module
 *
 * Exports database connection and repository functions.
 */

export {
  initDatabase,
  getPool,
  isDatabaseAvailable,
  query,
  transaction,
  closeDatabase,
  healthCheck,
  type DatabaseConfig,
} from './connection.js';

export {
  OrderRepository,
  getOrderRepository,
} from './order-repository.js';

export {
  initRedis,
  getRedis,
  isRedisAvailable,
  closeRedis,
  checkAndRecordNonce,
  checkRateLimit,
  getCached,
  setCached,
  deleteCached,
  type RedisConfig,
} from './redis.js';
