import { httpFixture } from '../support.ts';

/** The HTTP decorators of the late-loaded classes and of their test. */
export const { Api, Get, Post } = httpFixture('late-test');
