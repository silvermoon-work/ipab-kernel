export type Id = string;
export type BytesBase64Url = string;
export type Payload = { readonly data: BytesBase64Url };

export type DownRequestFrame = {
  readonly kind: "request";
  readonly id: Id;
  readonly payload: Payload;
};
export type DownNotifyFrame = {
  readonly kind: "notify";
  readonly payload: Payload;
};
export type DownStopFrame = {
  readonly kind: "stop";
};

export type UpResponseFrame = {
  readonly kind: "response";
  readonly id: Id;
  readonly payload: Payload;
};
export type UpMessageFrame = {
  readonly kind: "message";
  readonly payload: Payload;
};

export type DownFrame = DownRequestFrame | DownNotifyFrame | DownStopFrame;
export type UpFrame = UpResponseFrame | UpMessageFrame;
export type Down = DownFrame;
export type Up = UpFrame;

export type AppEnv = Readonly<Record<string, string | undefined>>;
export type KernelEndpoint = string;

export type RequestHandler = (
  id: Id,
  payload: Payload,
) => Payload | Promise<Payload>;
export type NotifyHandler = (payload: Payload) => void | Promise<void>;
export type StopHandler = () => void | Promise<void>;
export type UpMessageEmitter = (payload: Payload) => void | Promise<void>;

export type AppPortHandlers = {
  readonly onRequest: RequestHandler;
  readonly onNotify: NotifyHandler;
  readonly onStop: StopHandler;
};

export type AppPort = {
  readonly sendResponse: (id: Id, payload: Payload) => void | Promise<void>;
  readonly sendMessage: UpMessageEmitter;
};
