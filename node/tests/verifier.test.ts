import { USER_AGENT } from '../src/version';
import axios from 'axios';
import { AuthdogVerifier } from '../src/verifier';
import { AuthenticationError, APIError } from '../src/exceptions';
import { UserInfoResponse } from '../src/types';
import { vi } from 'vitest';

// Mock axios
vi.mock('axios');
const mockedAxios = axios as any;

describe('AuthdogVerifier', () => {
  let verifier: AuthdogVerifier;
  let mockAxiosInstance: any;

  beforeEach(() => {
    // Create a mock axios instance
    mockAxiosInstance = {
      get: vi.fn(),
      post: vi.fn(),
      put: vi.fn(),
      delete: vi.fn(),
    };

    // Mock axios.create to return our mock instance
    mockedAxios.create.mockReturnValue(mockAxiosInstance);

    // Create verifier instance
    verifier = new AuthdogVerifier({
      baseUrl: 'https://api.authdog.com',
      timeout: 5000,
    });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  describe('constructor', () => {
    it('should create axios instance with correct configuration', () => {
      expect(mockedAxios.create).toHaveBeenCalledWith({
        baseURL: 'https://api.authdog.com',
        timeout: 5000,
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': USER_AGENT,
        },
      });
    });

    it('should use default timeout when not provided', () => {
      new AuthdogVerifier({
        baseUrl: 'https://api.authdog.com',
      });

      expect(mockedAxios.create).toHaveBeenCalledWith({
        baseURL: 'https://api.authdog.com',
        timeout: 10000,
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': USER_AGENT,
        },
      });
    });

    it('should strip trailing slashes from baseUrl', () => {
      new AuthdogVerifier({
        baseUrl: 'https://api.authdog.com///',
      });

      expect(mockedAxios.create).toHaveBeenCalledWith(
        expect.objectContaining({ baseURL: 'https://api.authdog.com' }),
      );
    });

    it('should throw when baseUrl is missing or blank', () => {
      expect(() => new AuthdogVerifier({ baseUrl: '' })).toThrow(TypeError);
      expect(() => new AuthdogVerifier({ baseUrl: '   ' })).toThrow(TypeError);
    });
  });

  describe('verifyToken', () => {
    const mockUserInfoResponse: UserInfoResponse = {
      meta: {
        code: 200,
        message: 'Success',
      },
      session: {
        remainingSeconds: 3600,
      },
      user: {
        id: 'user-123',
        externalId: 'ext-123',
        userName: 'testuser',
        displayName: 'Test User',
        nickName: null,
        profileUrl: null,
        title: null,
        userType: null,
        preferredLanguage: null,
        locale: 'en-US',
        timezone: null,
        active: true,
        names: {
          id: 'name-123',
          formatted: 'Test User',
          familyName: 'User',
          givenName: 'Test',
          middleName: null,
          honorificPrefix: null,
          honorificSuffix: null,
        },
        photos: [],
        phoneNumbers: [],
        addresses: [],
        emails: [
          {
            id: 'email-123',
            value: 'test@example.com',
            type: 'primary',
          },
        ],
        verifications: [
          {
            id: 'verification-123',
            email: 'test@example.com',
            verified: true,
            createdAt: '2023-01-01T00:00:00Z',
            updatedAt: '2023-01-01T00:00:00Z',
          },
        ],
        provider: 'authdog',
        createdAt: '2023-01-01T00:00:00Z',
        updatedAt: '2023-01-01T00:00:00Z',
        environmentId: 'env-123',
      },
    };

    it('should successfully verify a token and map to AuthInfo', async () => {
      mockAxiosInstance.get.mockResolvedValue({
        data: mockUserInfoResponse,
      });

      const before = Date.now();
      const result = await verifier.verifyToken('test-access-token');
      const after = Date.now();

      expect(mockAxiosInstance.get).toHaveBeenCalledWith('/v1/userinfo', {
        headers: {
          'Authorization': 'Bearer test-access-token',
        },
      });

      expect(result.token).toBe('test-access-token');
      expect(result.subject).toBe('user-123');
      expect(result.username).toBe('testuser');
      expect(result.email).toBe('test@example.com');
      expect(result.scopes).toEqual([]);
      expect(result.user).toEqual(mockUserInfoResponse.user);

      // expiresAt is now + remainingSeconds (3600s)
      expect(result.expiresAt).toBeInstanceOf(Date);
      const expiresMs = (result.expiresAt as Date).getTime();
      expect(expiresMs).toBeGreaterThanOrEqual(before + 3600 * 1000);
      expect(expiresMs).toBeLessThanOrEqual(after + 3600 * 1000);
    });

    it('should map email to null when no emails are present', async () => {
      const response: UserInfoResponse = {
        ...mockUserInfoResponse,
        user: {
          ...mockUserInfoResponse.user,
          emails: [],
        },
      };
      mockAxiosInstance.get.mockResolvedValue({ data: response });

      const result = await verifier.verifyToken('test-access-token');

      expect(result.email).toBeNull();
    });

    it('should throw AuthenticationError for 401 status', async () => {
      const axiosError = {
        isAxiosError: true,
        response: {
          status: 401,
          data: { error: 'Unauthorized' },
        },
        message: 'Request failed with status code 401',
      };

      mockedAxios.isAxiosError.mockReturnValue(true);
      mockAxiosInstance.get.mockRejectedValue(axiosError);

      await expect(verifier.verifyToken('invalid-token')).rejects.toThrow(AuthenticationError);
      await expect(verifier.verifyToken('invalid-token')).rejects.toThrow('Unauthorized - invalid or expired token');
    });

    it('should throw APIError for 500 status', async () => {
      const axiosError = {
        isAxiosError: true,
        response: {
          status: 500,
          data: { error: 'Internal server error' },
        },
        message: 'Request failed with status code 500',
      };

      mockedAxios.isAxiosError.mockReturnValue(true);
      mockAxiosInstance.get.mockRejectedValue(axiosError);

      await expect(verifier.verifyToken('test-token')).rejects.toThrow(APIError);
      await expect(verifier.verifyToken('test-token')).rejects.toThrow('HTTP error 500');
    });

    it('should throw APIError for network errors', async () => {
      const networkError = {
        isAxiosError: true,
        message: 'Network Error',
        response: undefined,
      };

      mockedAxios.isAxiosError.mockReturnValue(true);
      mockAxiosInstance.get.mockRejectedValue(networkError);

      await expect(verifier.verifyToken('test-token')).rejects.toThrow(APIError);
      await expect(verifier.verifyToken('test-token')).rejects.toThrow('Request failed: Network Error');
    });

    it('should throw APIError with timeout message on ECONNABORTED', async () => {
      const timeoutError = {
        isAxiosError: true,
        code: 'ECONNABORTED',
        message: 'timeout of 5000ms exceeded',
        response: undefined,
      };

      mockedAxios.isAxiosError.mockReturnValue(true);
      mockAxiosInstance.get.mockRejectedValue(timeoutError);

      await expect(verifier.verifyToken('test-token')).rejects.toThrow(APIError);
      await expect(verifier.verifyToken('test-token')).rejects.toThrow('Request timed out');
    });

    it('should serialize object error response bodies instead of [object Object]', async () => {
      const axiosError = {
        isAxiosError: true,
        response: {
          status: 500,
          data: { error: 'Internal server error' },
        },
        message: 'Request failed with status code 500',
      };

      mockedAxios.isAxiosError.mockReturnValue(true);
      mockAxiosInstance.get.mockRejectedValue(axiosError);

      await expect(verifier.verifyToken('test-token')).rejects.toThrow(
        'HTTP error 500: {"error":"Internal server error"}',
      );
    });

    it('should reject empty access tokens without making a request', async () => {
      await expect(verifier.verifyToken('')).rejects.toThrow(AuthenticationError);
      await expect(verifier.verifyToken('   ')).rejects.toThrow(AuthenticationError);
      expect(mockAxiosInstance.get).not.toHaveBeenCalled();
    });

    it('should throw APIError when the userinfo payload is missing a user', async () => {
      mockAxiosInstance.get.mockResolvedValue({ data: {} });

      await expect(verifier.verifyToken('test-token')).rejects.toThrow(APIError);
    });

    it('should treat a non-positive remainingSeconds as no expiry', async () => {
      const response: UserInfoResponse = {
        ...mockUserInfoResponse,
        session: { remainingSeconds: 0 },
      };
      mockAxiosInstance.get.mockResolvedValue({ data: response });

      const result = await verifier.verifyToken('test-access-token');

      expect(result.expiresAt).toBeNull();
    });

    it('should throw APIError for non-axios errors', async () => {
      const genericError = new Error('Generic error');

      mockedAxios.isAxiosError.mockReturnValue(false);
      mockAxiosInstance.get.mockRejectedValue(genericError);

      await expect(verifier.verifyToken('test-token')).rejects.toThrow(APIError);
      await expect(verifier.verifyToken('test-token')).rejects.toThrow('Request failed: Generic error');
    });
  });
});
