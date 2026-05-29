import { USER_ROLE } from '@/modules/user/domain/constants/user.constants';

export type UserRole = (typeof USER_ROLE)[keyof typeof USER_ROLE];
