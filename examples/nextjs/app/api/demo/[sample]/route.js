import { NextResponse } from 'next/server';

export function GET(request) {
  return NextResponse.json({
    wouldBlock: request.headers.get('x-webdecoy-would-block') === 'true',
  });
}
